"""Parser and structural validator for Docker/OCI seccomp profiles.

Accepted inputs are either a bare seccomp profile (top-level ``defaultAction``)
or an OCI runtime bundle ``config.json`` containing ``linux.seccomp``.

Baysöz Labs <baysozlabs@proton.me>
https://github.com/yazilimbaysoz-svg/baysoz-syscallgate
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from baysoz_syscallgate.model import (
    KNOWN_ARCHITECTURES,
    KNOWN_COMPARATORS,
    MAX_ARG_INDEX,
    MAX_U64,
    ArgComparison,
    ArchMapEntry,
    Condition,
    Finding,
    Profile,
    ProfileError,
    Rule,
    Severity,
    resolve_action,
)

_SYSCALL_NAME = re.compile(r"^_?[a-z][a-z0-9_]*$")
_CAPABILITY_NAME = re.compile(r"^CAP_[A-Z0-9_]+$")


@dataclass
class ParseResult:
    """A normalized profile together with structural findings."""

    profile: Profile | None
    findings: list[Finding] = field(default_factory=list)


def _finding(
    rule_id: str,
    severity: Severity,
    title: str,
    message: str,
    remediation: str,
    source: str,
    *,
    syscall: str | None = None,
    rule_index: int | None = None,
    evidence: dict | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        title=title,
        message=message,
        remediation=remediation,
        source=source,
        syscall=syscall,
        rule_index=rule_index,
        evidence=evidence or {},
    )


def _extract_seccomp(document: Any, source: str) -> dict:
    if not isinstance(document, dict):
        raise ProfileError("top-level JSON value must be an object", source)
    linux = document.get("linux")
    if isinstance(linux, dict) and "seccomp" in linux:
        seccomp = linux["seccomp"]
        if not isinstance(seccomp, dict):
            raise ProfileError("linux.seccomp must be an object", source)
        return seccomp
    seccomp = document.get("seccomp")
    if isinstance(seccomp, dict) and "linux" not in document:
        return seccomp
    if "defaultAction" in document:
        return document
    raise ProfileError(
        "input is neither a seccomp profile nor an OCI config.json with linux.seccomp",
        source,
    )


def _parse_condition(
    value: Any,
    field_name: str,
    source: str,
    findings: list[Finding],
    rule_index: int | None,
) -> Condition:
    if value is None:
        return Condition()
    if not isinstance(value, dict):
        findings.append(
            _finding(
                "BSG013",
                Severity.MEDIUM,
                "Malformed rule condition",
                f"{field_name} must be an object",
                f"Represent {field_name} as a JSON object with caps, arches and/or minKernel.",
                source,
                rule_index=rule_index,
            )
        )
        return Condition()

    caps: list[str] = []
    raw_caps = value.get("caps")
    if raw_caps is not None:
        if isinstance(raw_caps, list):
            for cap in raw_caps:
                if isinstance(cap, str) and _CAPABILITY_NAME.match(cap):
                    caps.append(cap)
                else:
                    findings.append(
                        _finding(
                            "BSG013",
                            Severity.LOW,
                            "Malformed capability name",
                            f"{field_name}.caps contains an invalid capability entry",
                            "Use capability tokens of the form CAP_NAME.",
                            source,
                            rule_index=rule_index,
                            evidence={"entry": repr(cap)},
                        )
                    )
        else:
            findings.append(
                _finding(
                    "BSG013",
                    Severity.MEDIUM,
                    "Malformed capability condition",
                    f"{field_name}.caps must be an array of capability names",
                    "Use a JSON array such as [\"CAP_SYS_ADMIN\"].",
                    source,
                    rule_index=rule_index,
                )
            )

    arches: list[str] = []
    raw_arches = value.get("arches")
    if raw_arches is not None:
        if isinstance(raw_arches, list):
            for arch in raw_arches:
                if isinstance(arch, str) and arch in KNOWN_ARCHITECTURES:
                    arches.append(arch)
                else:
                    findings.append(
                        _finding(
                            "BSG018",
                            Severity.MEDIUM,
                            "Unknown architecture token",
                            f"{field_name}.arches contains an unrecognized architecture",
                            "Use a documented SCMP_ARCH_* token.",
                            source,
                            rule_index=rule_index,
                            evidence={"entry": repr(arch)},
                        )
                    )
        else:
            findings.append(
                _finding(
                    "BSG013",
                    Severity.MEDIUM,
                    "Malformed architecture condition",
                    f"{field_name}.arches must be an array",
                    "Use a JSON array of SCMP_ARCH_* tokens.",
                    source,
                    rule_index=rule_index,
                )
            )

    min_kernel: str | None = None
    raw_kernel = value.get("minKernel")
    if raw_kernel is not None:
        if isinstance(raw_kernel, str) and raw_kernel:
            min_kernel = raw_kernel
        else:
            findings.append(
                _finding(
                    "BSG013",
                    Severity.LOW,
                    "Malformed kernel condition",
                    f"{field_name}.minKernel must be a non-empty string",
                    "Use a kernel version string such as \"4.8\" or remove the condition.",
                    source,
                    rule_index=rule_index,
                )
            )

    return Condition(caps=tuple(caps), arches=tuple(arches), min_kernel=min_kernel)


def _parse_args(
    value: Any,
    source: str,
    findings: list[Finding],
    rule_index: int,
    syscall: str | None,
) -> tuple[ArgComparison, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        findings.append(
            _finding(
                "BSG008",
                Severity.HIGH,
                "Malformed argument list",
                "rule.args must be an array of comparisons",
                "Represent argument filters as an array of SCMP_CMP objects.",
                source,
                syscall=syscall,
                rule_index=rule_index,
            )
        )
        return ()

    parsed: list[ArgComparison] = []
    for position, raw in enumerate(value):
        if not isinstance(raw, dict):
            findings.append(
                _finding(
                    "BSG008",
                    Severity.HIGH,
                    "Malformed argument comparison",
                    f"args[{position}] must be an object",
                    "Represent each comparison as {index, op, value, valueTwo}.",
                    source,
                    syscall=syscall,
                    rule_index=rule_index,
                )
            )
            continue
        index = raw.get("index")
        op = raw.get("op")
        cmp_value = raw.get("value", 0)
        value_two = raw.get("valueTwo", 0)
        if isinstance(index, bool) or not isinstance(index, int):
            findings.append(
                _finding(
                    "BSG008",
                    Severity.HIGH,
                    "Invalid argument index",
                    f"args[{position}].index must be an integer",
                    "Use an argument index between 0 and 5.",
                    source,
                    syscall=syscall,
                    rule_index=rule_index,
                )
            )
            continue
        if index < 0 or index > MAX_ARG_INDEX:
            findings.append(
                _finding(
                    "BSG008",
                    Severity.HIGH,
                    "Argument index out of range",
                    f"args[{position}].index={index} is outside 0..{MAX_ARG_INDEX}",
                    "Only six syscall argument slots exist (0 through 5).",
                    source,
                    syscall=syscall,
                    rule_index=rule_index,
                )
            )
            continue
        if not isinstance(op, str) or op not in KNOWN_COMPARATORS:
            findings.append(
                _finding(
                    "BSG008",
                    Severity.HIGH,
                    "Unknown argument comparator",
                    f"args[{position}].op={op!r} is not a supported SCMP_CMP_* token",
                    "Use one of NE, LT, LE, EQ, GE, GT or MASKED_EQ.",
                    source,
                    syscall=syscall,
                    rule_index=rule_index,
                )
            )
            continue
        if isinstance(cmp_value, bool) or not isinstance(cmp_value, int) or not 0 <= cmp_value <= MAX_U64:
            findings.append(
                _finding(
                    "BSG008",
                    Severity.HIGH,
                    "Invalid comparison value",
                    f"args[{position}].value must be an unsigned 64-bit integer",
                    "Use a decimal value between 0 and 2^64-1.",
                    source,
                    syscall=syscall,
                    rule_index=rule_index,
                )
            )
            continue
        if isinstance(value_two, bool) or not isinstance(value_two, int) or not 0 <= value_two <= MAX_U64:
            findings.append(
                _finding(
                    "BSG008",
                    Severity.HIGH,
                    "Invalid comparison mask",
                    f"args[{position}].valueTwo must be an unsigned 64-bit integer",
                    "Use a decimal mask between 0 and 2^64-1.",
                    source,
                    syscall=syscall,
                    rule_index=rule_index,
                )
            )
            continue
        parsed.append(ArgComparison(index=index, op=op, value=cmp_value, value_two=value_two))
    return tuple(parsed)


def parse_profile(document: Any, source: str = "<input>") -> ParseResult:
    """Normalize a decoded JSON document into a :class:`Profile`.

    Structural problems are returned as findings. Only documents that cannot be
    interpreted at all raise :class:`ProfileError`.
    """
    seccomp = _extract_seccomp(document, source)
    findings: list[Finding] = []

    default_action = seccomp.get("defaultAction")
    if not isinstance(default_action, str):
        raise ProfileError("defaultAction must be a string", source)
    if resolve_action(default_action) is None:
        raise ProfileError(f"unknown defaultAction {default_action!r}", source)

    default_errno: int | None = None
    raw_default_errno = seccomp.get("defaultErrnoRet")
    if raw_default_errno is not None:
        if isinstance(raw_default_errno, bool) or not isinstance(raw_default_errno, int):
            findings.append(
                _finding(
                    "BSG003",
                    Severity.HIGH,
                    "Invalid defaultErrnoRet",
                    "defaultErrnoRet must be an integer",
                    "Use an errno value between 1 and 4095, or remove the field.",
                    source,
                )
            )
        else:
            default_errno = raw_default_errno

    architectures: list[str] = []
    raw_architectures = seccomp.get("architectures")
    if raw_architectures is not None:
        if isinstance(raw_architectures, list):
            for arch in raw_architectures:
                if isinstance(arch, str) and arch in KNOWN_ARCHITECTURES:
                    if arch not in architectures:
                        architectures.append(arch)
                else:
                    findings.append(
                        _finding(
                            "BSG018",
                            Severity.MEDIUM,
                            "Unknown architecture token",
                            "architectures contains an unrecognized entry",
                            "Use a documented SCMP_ARCH_* token.",
                            source,
                            evidence={"entry": repr(arch)},
                        )
                    )
        else:
            findings.append(
                _finding(
                    "BSG013",
                    Severity.HIGH,
                    "Malformed architectures",
                    "architectures must be an array of SCMP_ARCH_* tokens",
                    "Use a JSON array such as [\"SCMP_ARCH_X86_64\"].",
                    source,
                )
            )

    arch_map: list[ArchMapEntry] = []
    raw_arch_map = seccomp.get("archMap")
    if raw_arch_map is not None:
        if isinstance(raw_arch_map, list):
            for entry in raw_arch_map:
                if not isinstance(entry, dict):
                    findings.append(
                        _finding(
                            "BSG013",
                            Severity.MEDIUM,
                            "Malformed archMap entry",
                            "archMap entries must be objects",
                            "Use {architecture, subArchitectures} objects.",
                            source,
                        )
                    )
                    continue
                arch = entry.get("architecture")
                if not isinstance(arch, str) or arch not in KNOWN_ARCHITECTURES:
                    findings.append(
                        _finding(
                            "BSG018",
                            Severity.MEDIUM,
                            "Unknown archMap architecture",
                            "archMap entry has an unrecognized architecture",
                            "Use a documented SCMP_ARCH_* token.",
                            source,
                            evidence={"entry": repr(arch)},
                        )
                    )
                    continue
                subs: list[str] = []
                raw_subs = entry.get("subArchitectures")
                if raw_subs is not None:
                    if isinstance(raw_subs, list):
                        for sub in raw_subs:
                            if isinstance(sub, str) and sub in KNOWN_ARCHITECTURES:
                                if sub not in subs:
                                    subs.append(sub)
                            else:
                                findings.append(
                                    _finding(
                                        "BSG018",
                                        Severity.MEDIUM,
                                        "Unknown sub-architecture token",
                                        "archMap subArchitectures contains an unrecognized entry",
                                        "Use a documented SCMP_ARCH_* token.",
                                        source,
                                        evidence={"entry": repr(sub)},
                                    )
                                )
                    else:
                        findings.append(
                            _finding(
                                "BSG013",
                                Severity.MEDIUM,
                                "Malformed subArchitectures",
                                "archMap subArchitectures must be an array",
                                "Use a JSON array of SCMP_ARCH_* tokens.",
                                source,
                            )
                        )
                arch_map.append(ArchMapEntry(architecture=arch, sub_architectures=tuple(subs)))
        else:
            findings.append(
                _finding(
                    "BSG013",
                    Severity.MEDIUM,
                    "Malformed archMap",
                    "archMap must be an array of objects",
                    "Use a JSON array of {architecture, subArchitectures} objects.",
                    source,
                )
            )

    rules: list[Rule] = []
    raw_syscalls = seccomp.get("syscalls")
    if raw_syscalls is None:
        raw_syscalls = []
    if not isinstance(raw_syscalls, list):
        findings.append(
            _finding(
                "BSG013",
                Severity.HIGH,
                "Malformed syscalls list",
                "syscalls must be an array of rule objects",
                "Use a JSON array of {names, action, args?} objects.",
                source,
            )
        )
        raw_syscalls = []

    for index, raw_rule in enumerate(raw_syscalls):
        if not isinstance(raw_rule, dict):
            findings.append(
                _finding(
                    "BSG013",
                    Severity.HIGH,
                    "Malformed syscall rule",
                    f"syscalls[{index}] must be an object",
                    "Use a JSON object with names and action fields.",
                    source,
                    rule_index=index,
                )
            )
            continue

        raw_names = raw_rule.get("names")
        if not isinstance(raw_names, list) or not raw_names:
            findings.append(
                _finding(
                    "BSG007",
                    Severity.LOW,
                    "Empty syscall rule",
                    "rule has no syscall names and has no effect",
                    "Remove the rule or add at least one syscall name.",
                    source,
                    rule_index=index,
                )
            )
            continue

        names: list[str] = []
        for raw_name in raw_names:
            if not isinstance(raw_name, str) or not _SYSCALL_NAME.match(raw_name):
                findings.append(
                    _finding(
                        "BSG013",
                        Severity.MEDIUM,
                        "Invalid syscall name",
                        "rule contains a malformed syscall name",
                        "Use lowercase Linux syscall names such as openat or clone3.",
                        source,
                        rule_index=index,
                        evidence={"entry": repr(raw_name)},
                    )
                )
                continue
            if raw_name in names:
                findings.append(
                    _finding(
                        "BSG015",
                        Severity.LOW,
                        "Duplicate syscall name",
                        f"syscall {raw_name} is listed more than once in the same rule",
                        "Remove duplicate names from the rule.",
                        source,
                        syscall=raw_name,
                        rule_index=index,
                    )
                )
                continue
            names.append(raw_name)

        if not names:
            findings.append(
                _finding(
                    "BSG007",
                    Severity.LOW,
                    "Empty syscall rule",
                    "rule has no usable syscall names and has no effect",
                    "Remove the rule or correct the syscall names.",
                    source,
                    rule_index=index,
                )
            )
            continue

        action = raw_rule.get("action")
        if not isinstance(action, str) or resolve_action(action) is None:
            findings.append(
                _finding(
                    "BSG012",
                    Severity.HIGH,
                    "Unknown seccomp action",
                    f"rule action {action!r} is not a known SCMP_ACT_* token",
                    "Use a documented SCMP_ACT_* action.",
                    source,
                    rule_index=index,
                    evidence={"entry": repr(action)},
                )
            )
            continue

        args = _parse_args(raw_rule.get("args"), source, findings, index, names[0])
        includes = _parse_condition(raw_rule.get("includes"), "includes", source, findings, index)
        excludes = _parse_condition(raw_rule.get("excludes"), "excludes", source, findings, index)

        errno_ret: int | None = None
        raw_errno = raw_rule.get("errnoRet")
        if raw_errno is not None:
            if isinstance(raw_errno, bool) or not isinstance(raw_errno, int):
                findings.append(
                    _finding(
                        "BSG003",
                        Severity.HIGH,
                        "Invalid rule errnoRet",
                        "rule errnoRet must be an integer",
                        "Use an errno value between 1 and 4095, or remove the field.",
                        source,
                        syscall=names[0],
                        rule_index=index,
                    )
                )
            else:
                errno_ret = raw_errno

        comment = raw_rule.get("comment")
        if not isinstance(comment, str):
            comment = None

        rules.append(
            Rule(
                index=index,
                names=tuple(names),
                action=action,
                args=args,
                includes=includes,
                excludes=excludes,
                errno_ret=errno_ret,
                comment=comment,
            )
        )

    profile = Profile(
        source=source,
        default_action=default_action,
        default_errno_ret=default_errno,
        architectures=tuple(architectures),
        arch_map=tuple(arch_map),
        rules=tuple(rules),
        raw=seccomp,
    )
    return ParseResult(profile=profile, findings=findings)


def load_profile(path: Path | str) -> ParseResult:
    """Read and parse a profile from disk."""
    source = str(path)
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ProfileError(f"cannot read file: {exc}", source) from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProfileError(f"invalid JSON at line {exc.lineno}: {exc.msg}", source) from exc
    return parse_profile(document, source)

"""Deterministic conformance and reachability analysis for seccomp profiles.

The engine is intentionally fail-closed. Reachability is an over-approximation:
a dangerous syscall is reported when *any* non-blocking path can reach it under
the worst-case kernel version and capability set. This is the correct bias for
a CI security gate because a missed boundary is worse than a reviewed one.

Baysöz Labs <baysozlabs@proton.me>
https://github.com/yazilimbaysoz-svg/baysoz-syscallgate
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from baysoz_syscallgate import catalog
from baysoz_syscallgate.model import (
    MAX_ERRNO,
    MIN_ERRNO,
    AnalysisResult,
    Condition,
    Finding,
    Profile,
    Rule,
    Severity,
    downgrade,
)

def _errno_of(rule: Rule) -> int | None:
    if rule.info.name != "SCMP_ACT_ERRNO":
        return None
    return 1 if rule.errno_ret is None else rule.errno_ret


def _default_signature(profile: Profile) -> tuple[str, int | None]:
    info = profile.default_info
    signature: int | None = None
    if info.name == "SCMP_ACT_ERRNO":
        signature = profile.effective_default_errno()
    return info.name, signature


def _rule_signature(rule: Rule) -> tuple[str, int | None]:
    return rule.info.name, _errno_of(rule)


def _arch_scope(rule: Rule, enabled: Sequence[str]) -> set[str] | None:
    if not enabled:
        return None
    return {arch for arch in enabled if rule.applies_to_arch(arch)}


def _scopes_overlap(
    left: set[str] | None, right: set[str] | None
) -> bool:
    if left is None or right is None:
        return True
    return bool(left & right)


def _condition_evidence(rule: Rule) -> dict:
    data: dict = {}
    if rule.includes.caps:
        data["includes_caps"] = list(rule.includes.caps)
    if rule.excludes.caps:
        data["excludes_caps"] = list(rule.excludes.caps)
    if rule.includes.arches:
        data["includes_arches"] = list(rule.includes.arches)
    if rule.excludes.arches:
        data["excludes_arches"] = list(rule.excludes.arches)
    if rule.includes.min_kernel:
        data["min_kernel"] = rule.includes.min_kernel
    return data


def _finding(
    rule_id: str,
    severity: Severity,
    title: str,
    message: str,
    remediation: str,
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
        source="",
        syscall=syscall,
        rule_index=rule_index,
        evidence=evidence or {},
    )


def _check_default_action(profile: Profile) -> list[Finding]:
    findings: list[Finding] = []
    info = profile.default_info
    if info.permits:
        findings.append(
            _finding(
                "BSG001",
                Severity.HIGH,
                "Permissive default action",
                (
                    f"defaultAction is {info.name} ({info.description}); every syscall that is "
                    "not explicitly denied reaches the kernel."
                ),
                "Use SCMP_ACT_ERRNO, SCMP_ACT_TRAP or SCMP_ACT_KILL_PROCESS as the default and "
                "allow-list only the syscalls the workload needs.",
                evidence={"action": info.name, "enforcement": info.enforcement},
            )
        )
    elif info.mediated:
        findings.append(
            _finding(
                "BSG001",
                Severity.MEDIUM,
                "Mediated default action",
                (
                    f"defaultAction is {info.name} ({info.description}); enforcement depends on an "
                    "external supervisor being installed and correct."
                ),
                "Prefer a hard-denying default action unless a reviewed user-notify or ptrace "
                "supervisor is part of the deployment.",
                evidence={"action": info.name, "enforcement": info.enforcement},
            )
        )

    if info.name == "SCMP_ACT_ERRNO":
        errno = profile.default_errno_ret
        if errno is not None and not MIN_ERRNO <= errno <= MAX_ERRNO:
            findings.append(
                _finding(
                    "BSG003",
                    Severity.HIGH,
                    "Invalid default errno",
                    f"defaultErrnoRet={errno} is outside the valid errno range 1..{MAX_ERRNO}.",
                    "Use a valid positive errno such as 1 (EPERM) or 13 (EACCES).",
                    evidence={"errno": errno},
                )
            )
    elif profile.default_errno_ret is not None:
        findings.append(
            _finding(
                "BSG002",
                Severity.LOW,
                "defaultErrnoRet is ignored",
                (
                    f"defaultErrnoRet={profile.default_errno_ret} is set but defaultAction "
                    f"{info.name} does not consume an errno value."
                ),
                "Remove defaultErrnoRet or switch the default action to SCMP_ACT_ERRNO.",
                evidence={"errno": profile.default_errno_ret, "action": info.name},
            )
        )
    return findings


def _check_rule(
    rule: Rule,
    default_signature: tuple[str, int | None],
    enabled: Sequence[str],
) -> list[Finding]:
    findings: list[Finding] = []
    info = rule.info
    primary = rule.names[0]
    scope = _arch_scope(rule, enabled)

    if info.name == "SCMP_ACT_ERRNO":
        if rule.errno_ret is not None and not MIN_ERRNO <= rule.errno_ret <= MAX_ERRNO:
            findings.append(
                _finding(
                    "BSG003",
                    Severity.HIGH,
                    "Invalid rule errno",
                    f"errnoRet={rule.errno_ret} is outside the valid errno range 1..{MAX_ERRNO}.",
                    "Use a valid positive errno such as 1 (EPERM) or 13 (EACCES).",
                    syscall=primary,
                    rule_index=rule.index,
                    evidence={"errno": rule.errno_ret},
                )
            )
    elif rule.errno_ret is not None and info.name != "SCMP_ACT_TRACE":
        findings.append(
            _finding(
                "BSG002",
                Severity.MEDIUM,
                "errnoRet on an action that cannot consume it",
                (
                    f"rule for {', '.join(rule.names)} sets errnoRet={rule.errno_ret} on "
                    f"{info.name}; conforming runtimes reject this and some runtimes silently "
                    "ignore the errno."
                ),
                "Remove errnoRet or use SCMP_ACT_ERRNO.",
                syscall=primary,
                rule_index=rule.index,
                evidence={"errno": rule.errno_ret, "action": info.name},
            )
        )

    if _rule_signature(rule) == default_signature:
        findings.append(
            _finding(
                "BSG006",
                Severity.LOW,
                "Redundant rule",
                (
                    f"rule for {', '.join(rule.names)} repeats the default action "
                    f"{info.name} and has no additional effect."
                ),
                "Remove the rule or change it to express a real restriction.",
                syscall=primary,
                rule_index=rule.index,
                evidence={"action": info.name},
            )
        )

    if enabled and scope is not None and not scope:
        findings.append(
            _finding(
                "BSG010",
                Severity.MEDIUM,
                "Rule is unreachable on every enabled architecture",
                (
                    f"rule for {', '.join(rule.names)} is scoped to "
                    f"{list(rule.includes.arches)} but the profile enables {list(enabled)}."
                ),
                "Align includes.arches with the profile architecture set or remove the rule.",
                syscall=primary,
                rule_index=rule.index,
                evidence={
                    "includes_arches": list(rule.includes.arches),
                    "enabled_architectures": list(enabled),
                },
            )
        )

    for position, cmp in enumerate(rule.args):
        if cmp.is_masked_eq:
            mask = cmp.value
            datum = cmp.value_two
            if mask == 0 and datum == 0:
                findings.append(
                    _finding(
                        "BSG009",
                        Severity.LOW,
                        "Ineffective argument mask",
                        (
                            f"rule for {', '.join(rule.names)} uses MASKED_EQ with mask 0 and datum "
                            "0, which matches every argument value."
                        ),
                        "Use a non-zero mask that isolates the security-relevant flag bits.",
                        syscall=primary,
                        rule_index=rule.index,
                        evidence={"arg_index": cmp.index, "position": position},
                    )
                )
            elif mask == 0:
                findings.append(
                    _finding(
                        "BSG009",
                        Severity.MEDIUM,
                        "Dead argument condition",
                        (
                            f"rule for {', '.join(rule.names)} uses MASKED_EQ with mask 0 and a "
                            "non-zero datum, so it can never match."
                        ),
                        "Set a non-zero mask or remove the condition.",
                        syscall=primary,
                        rule_index=rule.index,
                        evidence={
                            "arg_index": cmp.index,
                            "datum": datum,
                            "position": position,
                        },
                    )
                )
            elif datum & ~mask & ((1 << 64) - 1):
                findings.append(
                    _finding(
                        "BSG009",
                        Severity.MEDIUM,
                        "Dead argument condition",
                        (
                            f"rule for {', '.join(rule.names)} requires datum bits outside the "
                            "mask, so (arg & mask) == datum can never be true."
                        ),
                        "Clear datum bits outside the mask.",
                        syscall=primary,
                        rule_index=rule.index,
                        evidence={
                            "arg_index": cmp.index,
                            "mask": mask,
                            "datum": datum,
                            "position": position,
                        },
                    )
                )
        elif cmp.value_two != 0:
            findings.append(
                _finding(
                    "BSG009",
                    Severity.LOW,
                    "Ignored valueTwo field",
                    (
                        f"rule for {', '.join(rule.names)} sets valueTwo on {cmp.op}, which only "
                        "uses value."
                    ),
                    "Remove valueTwo or use SCMP_CMP_MASKED_EQ.",
                    syscall=primary,
                    rule_index=rule.index,
                    evidence={"arg_index": cmp.index, "op": cmp.op, "position": position},
                )
            )
    return findings


def _check_conflicts(
    profile: Profile, enabled: Sequence[str]
) -> list[Finding]:
    findings: list[Finding] = []
    by_syscall: dict[str, list[Rule]] = {}
    for rule in profile.rules:
        for name in rule.names:
            by_syscall.setdefault(name, []).append(rule)

    for name in sorted(by_syscall):
        rules = by_syscall[name]
        if len(rules) < 2:
            continue
        conflicting = False
        witness: list[dict] = []
        for i, left in enumerate(rules):
            for right in rules[i + 1 :]:
                if _rule_signature(left) == _rule_signature(right):
                    continue
                if not _scopes_overlap(
                    _arch_scope(left, enabled), _arch_scope(right, enabled)
                ):
                    continue
                conflicting = True
                witness.append(
                    {
                        "rule_index": left.index,
                        "action": left.action,
                        "errno": _errno_of(left),
                    }
                )
                witness.append(
                    {
                        "rule_index": right.index,
                        "action": right.action,
                        "errno": _errno_of(right),
                    }
                )
        if conflicting:
            deduped: list[dict] = []
            seen: set[tuple[int, str, int | None]] = set()
            for item in witness:
                key = (item["rule_index"], item["action"], item["errno"])
                if key not in seen:
                    seen.add(key)
                    deduped.append(item)
            findings.append(
                _finding(
                    "BSG005",
                    Severity.MEDIUM,
                    "Conflicting actions for one syscall",
                    (
                        f"{name} has rules with different actions; libseccomp composition of "
                        "overlapping chains is order-sensitive and the effective action is "
                        "ambiguous."
                    ),
                    "Consolidate to a single action per syscall/argument branch and use argument "
                    "filters for exceptions.",
                    syscall=name,
                    evidence={"rules": deduped},
                )
            )
    return findings


def _reachability(
    profile: Profile,
    name: str,
    rules: Sequence[Rule],
    enabled: Sequence[str],
) -> tuple[bool, str, list[int], Condition | None]:
    applicable = [
        rule
        for rule in rules
        if enabled == () or _arch_scope(rule, enabled)
    ]
    unconditional = [rule for rule in applicable if not rule.has_args]
    uncond_block = [rule for rule in unconditional if rule.info.blocks]
    uncond_open = [rule for rule in unconditional if not rule.info.blocks]

    if uncond_block and not uncond_open:
        return False, "block", [rule.index for rule in uncond_block], None
    if uncond_open:
        permit = any(rule.info.permits for rule in uncond_open)
        indices = [rule.index for rule in uncond_open]
        condition = uncond_open[0].includes if uncond_open[0].includes.gated else None
        return True, "permit" if permit else "mediate", indices, condition

    default = profile.default_info
    if default.permits:
        return True, "permit", [], None
    if default.mediated:
        return True, "mediate", [], None

    conditional_open = [rule for rule in applicable if rule.has_args and not rule.info.blocks]
    if conditional_open:
        permit = any(rule.info.permits for rule in conditional_open)
        condition = (
            conditional_open[0].includes if conditional_open[0].includes.gated else None
        )
        return (
            True,
            "permit" if permit else "mediate",
            [rule.index for rule in conditional_open],
            condition,
        )
    return False, "block", [], None


def _check_dangerous(
    profile: Profile, enabled: Sequence[str]
) -> list[Finding]:
    findings: list[Finding] = []
    by_syscall: dict[str, list[Rule]] = {}
    for rule in profile.rules:
        for name in rule.names:
            by_syscall.setdefault(name, []).append(rule)

    explicit: list[Finding] = []
    default_only: list[tuple[str, catalog.SyscallRisk]] = []

    for name in catalog.dangerous_names():
        risk = catalog.lookup(name)
        if risk is None:
            continue
        reachable, enforcement, indices, condition = _reachability(
            profile, name, by_syscall.get(name, []), enabled
        )
        if not reachable:
            continue
        severity = risk.severity if enforcement == "permit" else downgrade(risk.severity)
        evidence: dict = {
            "category": risk.category,
            "rationale": risk.rationale,
            "enforcement": enforcement,
            "via": "rule" if indices else "default",
        }
        if indices:
            evidence["rule_indices"] = indices
        if condition is not None:
            evidence["gated_by"] = {
                "caps": list(condition.caps),
                "arches": list(condition.arches),
                "min_kernel": condition.min_kernel,
            }
        if indices:
            explicit.append(
                _finding(
                    "BSG004",
                    severity,
                    "Dangerous syscall is reachable",
                    (
                        f"{name} is reachable through {enforcement} rule(s) "
                        f"{indices}: {risk.rationale}"
                    ),
                    "Deny the syscall in the default action or add an argument-filtered deny "
                    "rule that is strictly stronger than the permissive path.",
                    syscall=name,
                    evidence=evidence,
                )
            )
        else:
            default_only.append((name, risk))

    findings.extend(explicit)

    if default_only:
        names = [name for name, _ in default_only]
        default_enforcement = profile.default_info.enforcement
        worst = max(
            (
                risk.severity if default_enforcement == "permit" else downgrade(risk.severity)
                for _, risk in default_only
            ),
            key=lambda sev: list(Severity).index(sev),
        )
        findings.append(
            _finding(
                "BSG004",
                worst,
                "Default action exposes dangerous syscalls",
                (
                    f"the profile default action reaches {len(names)} catalogued dangerous "
                    "syscalls, including: " + ", ".join(names[:15]) + (" ..." if len(names) > 15 else "")
                ),
                "Adopt a denying default action and allow-list only the syscalls the workload "
                "actually needs.",
                evidence={
                    "category": "aggregate",
                    "enforcement": profile.default_info.enforcement,
                    "via": "default",
                    "syscalls": names,
                    "count": len(names),
                },
            )
        )
    return findings


def _check_architecture(profile: Profile) -> list[Finding]:
    findings: list[Finding] = []
    enabled = profile.enabled_architectures()
    if not enabled and not profile.architectures and not profile.arch_map:
        findings.append(
            _finding(
                "BSG016",
                Severity.INFO,
                "No architecture set declared",
                (
                    "the profile does not declare architectures or archMap; the runtime will "
                    "apply its native default, so multi-architecture behaviour is unverified."
                ),
                "Declare an explicit architectures list to make the filter reproducible.",
                evidence={},
            )
        )
    if "SCMP_ARCH_X32" in enabled:
        findings.append(
            _finding(
                "BSG011",
                Severity.MEDIUM,
                "x32 ABI enabled",
                (
                    "SCMP_ARCH_X32 is enabled; the x32 ABI adds a parallel syscall numbering "
                    "space that has historically bypassed filters written only for x86_64."
                ),
                "Remove SCMP_ARCH_X32 unless the workload genuinely requires the x32 ABI.",
                evidence={"enabled_architectures": list(enabled)},
            )
        )
    return findings


def analyze(profile: Profile, parse_findings: Iterable[Finding] = ()) -> AnalysisResult:
    """Run every conformance and reachability check against a profile."""
    enabled = profile.enabled_architectures()
    default_signature = _default_signature(profile)

    findings: list[Finding] = list(parse_findings)
    findings.extend(_check_default_action(profile))
    for rule in profile.rules:
        findings.extend(_check_rule(rule, default_signature, enabled))
    findings.extend(_check_conflicts(profile, enabled))
    findings.extend(_check_dangerous(profile, enabled))
    findings.extend(_check_architecture(profile))

    for finding in findings:
        finding.source = profile.source

    order = {severity: rank for rank, severity in enumerate(Severity)}
    findings.sort(
        key=lambda f: (
            -order[f.severity],
            f.rule_id,
            f.syscall or "",
            f.rule_index if f.rule_index is not None else -1,
        )
    )

    summary = {
        "default_action": profile.default_action,
        "rules": len(profile.rules),
        "syscalls": len({name for rule in profile.rules for name in rule.names}),
        "architectures": list(enabled),
        "catalogued_syscalls": len(catalog.catalog()),
        "counts": {
            severity.value: sum(1 for f in findings if f.severity == severity)
            for severity in Severity
        },
    }
    return AnalysisResult(profile=profile, findings=findings, summary=summary)

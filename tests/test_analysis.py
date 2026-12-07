"""Analysis-engine tests for baysoz-syscallgate — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

from baysoz_syscallgate.analysis import analyze
from baysoz_syscallgate.model import AnalysisResult, Finding, Severity
from baysoz_syscallgate.parser import parse_profile

FIXTURES = Path(__file__).parent / "fixtures"


def _analyze(document: dict) -> AnalysisResult:
    parsed = parse_profile(document, "<test>")
    assert parsed.profile is not None
    return analyze(parsed.profile, parsed.findings)


def _doc(syscalls: list[dict], default: str = "SCMP_ACT_ERRNO", **extra: object) -> dict:
    document: dict = {
        "defaultAction": default,
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": syscalls,
    }
    document.update(extra)
    return document


def _ids(result: AnalysisResult) -> set[str]:
    return {finding.rule_id for finding in result.findings}


def _matching(
    result: AnalysisResult, rule_id: str, syscall: str | None = None
) -> list[Finding]:
    return [
        finding
        for finding in result.findings
        if finding.rule_id == rule_id
        and (syscall is None or finding.syscall == syscall)
    ]


def test_permissive_default_is_high() -> None:
    result = _analyze(_doc([], default="SCMP_ACT_ALLOW"))
    findings = _matching(result, "BSG001")
    assert findings and findings[0].severity is Severity.HIGH


def test_mediated_default_is_medium() -> None:
    result = _analyze(_doc([], default="SCMP_ACT_NOTIFY"))
    findings = _matching(result, "BSG001")
    assert findings and findings[0].severity is Severity.MEDIUM


def test_hardened_profile_is_clean() -> None:
    parsed = parse_profile(
        json.loads((FIXTURES / "hardened.json").read_text(encoding="utf-8")),
        "hardened.json",
    )
    assert parsed.profile is not None
    result = analyze(parsed.profile, parsed.findings)
    assert result.findings == []
    assert result.max_severity is Severity.INFO


def test_default_allow_aggregates_dangerous_syscalls() -> None:
    result = _analyze(_doc([], default="SCMP_ACT_ALLOW"))
    aggregate = [
        finding
        for finding in result.findings
        if finding.rule_id == "BSG004" and finding.evidence.get("via") == "default"
    ]
    assert len(aggregate) == 1
    assert aggregate[0].severity is Severity.CRITICAL
    assert aggregate[0].evidence["count"] > 10
    assert "bpf" in aggregate[0].evidence["syscalls"]


def test_mediated_default_downgrades_aggregate() -> None:
    result = _analyze(_doc([], default="SCMP_ACT_TRACE"))
    aggregate = [
        finding
        for finding in result.findings
        if finding.rule_id == "BSG004" and finding.evidence.get("via") == "default"
    ]
    assert aggregate and aggregate[0].severity is Severity.HIGH
    assert aggregate[0].evidence["enforcement"] == "mediate"


def test_explicit_allow_reaches_dangerous_syscall() -> None:
    result = _analyze(_doc([{"names": ["bpf"], "action": "SCMP_ACT_ALLOW"}]))
    findings = _matching(result, "BSG004", "bpf")
    assert findings and findings[0].severity is Severity.CRITICAL
    assert findings[0].evidence["via"] == "rule"


def test_conditional_allow_reaches_dangerous_syscall() -> None:
    result = _analyze(
        _doc(
            [
                {
                    "names": ["process_vm_readv"],
                    "action": "SCMP_ACT_ALLOW",
                    "args": [{"index": 0, "op": "SCMP_CMP_EQ", "value": 1}],
                }
            ]
        )
    )
    findings = _matching(result, "BSG004", "process_vm_readv")
    assert findings and findings[0].severity is Severity.HIGH


def test_unconditional_deny_suppresses_dangerous_allow() -> None:
    result = _analyze(
        _doc([{"names": ["bpf"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}], default="SCMP_ACT_ALLOW")
    )
    assert not _matching(result, "BSG004", "bpf")
    assert _matching(result, "BSG001")


def test_conflicting_actions_are_reported() -> None:
    result = _analyze(
        _doc(
            [
                {"names": ["mount"], "action": "SCMP_ACT_ALLOW"},
                {"names": ["mount"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1},
            ]
        )
    )
    assert _matching(result, "BSG005", "mount")
    assert _matching(result, "BSG004", "mount")


def test_conflict_respects_disjoint_arch_scopes() -> None:
    result = _analyze(
        _doc(
            [
                {
                    "names": ["read"],
                    "action": "SCMP_ACT_ALLOW",
                    "includes": {"arches": ["SCMP_ARCH_X86_64"]},
                },
                {
                    "names": ["read"],
                    "action": "SCMP_ACT_ERRNO",
                    "errnoRet": 1,
                    "includes": {"arches": ["SCMP_ARCH_ARM"]},
                },
            ]
        )
    )
    conflicts = _matching(result, "BSG005", "read")
    assert conflicts == []


def test_errno_on_allow_is_reported() -> None:
    result = _analyze(
        _doc([{"names": ["read"], "action": "SCMP_ACT_ALLOW", "errnoRet": 13}])
    )
    findings = _matching(result, "BSG002", "read")
    assert findings and findings[0].severity is Severity.MEDIUM


def test_default_errno_on_allow_is_low() -> None:
    result = _analyze(_doc([], default="SCMP_ACT_ALLOW", defaultErrnoRet=1))
    findings = [
        finding
        for finding in result.findings
        if finding.rule_id == "BSG002" and finding.syscall is None
    ]
    assert findings and findings[0].severity is Severity.LOW


def test_invalid_errno_is_high() -> None:
    result = _analyze(
        _doc([{"names": ["read"], "action": "SCMP_ACT_ERRNO", "errnoRet": 0}])
    )
    findings = _matching(result, "BSG003", "read")
    assert findings and findings[0].severity is Severity.HIGH


def test_redundant_rule_is_low() -> None:
    result = _analyze(
        _doc(
            [{"names": ["read"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}],
            defaultErrnoRet=1,
        )
    )
    findings = _matching(result, "BSG006", "read")
    assert findings and findings[0].severity is Severity.LOW


def test_dead_architecture_rule_is_medium() -> None:
    result = _analyze(
        _doc(
            [
                {
                    "names": ["read"],
                    "action": "SCMP_ACT_ALLOW",
                    "includes": {"arches": ["SCMP_ARCH_ARM"]},
                }
            ]
        )
    )
    findings = _matching(result, "BSG010", "read")
    assert findings and findings[0].severity is Severity.MEDIUM


def test_x32_is_medium() -> None:
    result = _analyze(
        {
            "defaultAction": "SCMP_ACT_ERRNO",
            "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_X32"],
        }
    )
    findings = _matching(result, "BSG011")
    assert findings and findings[0].severity is Severity.MEDIUM


def test_missing_architecture_set_is_info() -> None:
    result = _analyze({"defaultAction": "SCMP_ACT_ERRNO"})
    findings = _matching(result, "BSG016")
    assert findings and findings[0].severity is Severity.INFO


def test_masked_eq_zero_mask_zero_datum_is_low() -> None:
    result = _analyze(
        _doc(
            [
                {
                    "names": ["read"],
                    "action": "SCMP_ACT_ALLOW",
                    "args": [
                        {"index": 0, "value": 0, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}
                    ],
                }
            ]
        )
    )
    findings = _matching(result, "BSG009", "read")
    assert findings and findings[0].severity is Severity.LOW


def test_masked_eq_zero_mask_nonzero_datum_is_medium() -> None:
    result = _analyze(
        _doc(
            [
                {
                    "names": ["read"],
                    "action": "SCMP_ACT_ALLOW",
                    "args": [
                        {"index": 0, "value": 0, "valueTwo": 5, "op": "SCMP_CMP_MASKED_EQ"}
                    ],
                }
            ]
        )
    )
    findings = _matching(result, "BSG009", "read")
    assert findings and findings[0].severity is Severity.MEDIUM


def test_masked_eq_datum_outside_mask_is_medium() -> None:
    result = _analyze(
        _doc(
            [
                {
                    "names": ["read"],
                    "action": "SCMP_ACT_ALLOW",
                    "args": [
                        {
                            "index": 0,
                            "value": 255,
                            "valueTwo": 256,
                            "op": "SCMP_CMP_MASKED_EQ",
                        }
                    ],
                }
            ]
        )
    )
    findings = _matching(result, "BSG009", "read")
    assert any(finding.severity is Severity.MEDIUM for finding in findings)


def test_non_masked_value_two_is_low() -> None:
    result = _analyze(
        _doc(
            [
                {
                    "names": ["read"],
                    "action": "SCMP_ACT_ALLOW",
                    "args": [
                        {"index": 0, "value": 1, "valueTwo": 5, "op": "SCMP_CMP_EQ"}
                    ],
                }
            ]
        )
    )
    findings = _matching(result, "BSG009", "read")
    assert findings and findings[0].severity is Severity.LOW


def test_capability_gating_is_preserved_in_evidence() -> None:
    result = _analyze(
        _doc(
            [
                {
                    "names": ["keyctl"],
                    "action": "SCMP_ACT_ALLOW",
                    "includes": {"caps": ["CAP_SYS_ADMIN"]},
                }
            ]
        )
    )
    findings = _matching(result, "BSG004", "keyctl")
    assert findings
    assert findings[0].evidence["gated_by"]["caps"] == ["CAP_SYS_ADMIN"]


def test_findings_are_sorted_by_severity() -> None:
    result = _analyze(_doc([], default="SCMP_ACT_ALLOW"))
    ranks = [list(Severity).index(finding.severity) for finding in result.findings]
    assert ranks == sorted(ranks, reverse=True)


def test_adversarial_fixture_hits_expected_rules() -> None:
    parsed = parse_profile(
        json.loads((FIXTURES / "adversarial.json").read_text(encoding="utf-8")),
        "adversarial.json",
    )
    assert parsed.profile is not None
    result = analyze(parsed.profile, parsed.findings)
    ids = _ids(result)
    assert {
        "BSG001",
        "BSG002",
        "BSG003",
        "BSG004",
        "BSG005",
        "BSG006",
        "BSG007",
        "BSG008",
        "BSG009",
        "BSG010",
        "BSG011",
        "BSG015",
    } <= ids

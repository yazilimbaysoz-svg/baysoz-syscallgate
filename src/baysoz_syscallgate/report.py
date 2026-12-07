"""Text, JSON and SARIF 2.1.0 renderers for the seccomp oracle.

Baysöz Labs <baysozlabs@proton.me>
https://github.com/yazilimbaysoz-svg/baysoz-syscallgate
"""

from __future__ import annotations

import json
from collections.abc import Sequence

from baysoz_syscallgate.model import (
    ATTRIBUTION,
    PROJECT_URL,
    SEVERITY_RANK,
    AnalysisResult,
    Finding,
    Severity,
    __version__,
)
from baysoz_syscallgate.rulesmeta import RULE_META, TAGS

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def verdict(result: AnalysisResult, fail_on: Severity | None) -> tuple[bool, str]:
    """Return whether the result passes and the maximum severity label."""
    maximum = result.max_severity
    if fail_on is None:
        return True, maximum.value
    return SEVERITY_RANK[maximum] < SEVERITY_RANK[fail_on], maximum.value


def overall_verdict(
    results: Sequence[AnalysisResult], fail_on: Severity | None
) -> tuple[bool, str]:
    passed = True
    maximum = Severity.INFO
    for result in results:
        result_passed, _ = verdict(result, fail_on)
        passed = passed and result_passed
        if SEVERITY_RANK[result.max_severity] > SEVERITY_RANK[maximum]:
            maximum = result.max_severity
    return passed, maximum.value


def _counts_line(counts: dict[str, int]) -> str:
    order = ["critical", "high", "medium", "low", "info"]
    return ", ".join(f"{counts.get(name, 0)} {name}" for name in order)


def _evidence_line(evidence: dict) -> str:
    parts: list[str] = []
    for key in (
        "via",
        "enforcement",
        "rule_indices",
        "category",
        "includes_caps",
        "includes_arches",
        "min_kernel",
    ):
        if key in evidence and evidence[key] not in ([], None, ""):
            parts.append(f"{key}={evidence[key]}")
    if "count" in evidence:
        parts.append(f"count={evidence['count']}")
    return " ".join(parts)


def render_text(
    results: Sequence[AnalysisResult],
    fail_on: Severity | None,
    min_severity: Severity = Severity.INFO,
) -> str:
    """Render a deterministic human-readable report."""
    lines: list[str] = []
    lines.append(f"baysoz-syscallgate {__version__} — {ATTRIBUTION}")
    lines.append(PROJECT_URL)
    threshold = "none" if fail_on is None else fail_on.value
    lines.append(f"gate threshold: {threshold} | display threshold: {min_severity.value}")

    for result in results:
        profile = result.profile
        enabled = ", ".join(profile.enabled_architectures()) or "(runtime default)"
        lines.append("")
        lines.append(f"== {profile.source} ==")
        lines.append(
            f"default={profile.default_action} ({profile.default_info.enforcement}) "
            f"rules={len(profile.rules)} "
            f"syscalls={result.summary.get('syscalls', 0)} architectures={enabled}"
        )
        shown = [
            finding
            for finding in result.findings
            if SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[min_severity]
        ]
        if not shown:
            lines.append(f"No findings at or above {min_severity.value}.")
        for finding in shown:
            detail = f"[{finding.syscall}]" if finding.syscall else ""
            rule = f" #{finding.rule_index}" if finding.rule_index is not None else ""
            lines.append("")
            lines.append(
                f"{finding.severity.value.upper():8} {finding.rule_id} {detail}{rule} "
                f"{finding.title}"
            )
            evidence = _evidence_line(finding.evidence)
            if evidence:
                lines.append(f"  {evidence}")
            lines.append(f"  {finding.message}")
            lines.append(f"  fix: {finding.remediation}")
        passed, maximum = verdict(result, fail_on)
        state = "PASS" if passed else "FAIL"
        lines.append("")
        lines.append(f"Findings: {_counts_line(result.counts())}")
        lines.append(f"Verdict: {state} (threshold {threshold}, max severity {maximum})")

    passed, maximum = overall_verdict(results, fail_on)
    state = "PASS" if passed else "FAIL"
    total = sum(len(result.findings) for result in results)
    lines.append("")
    lines.append(
        f"OVERALL: {state} — {len(results)} profile(s), {total} finding(s), "
        f"max severity {maximum}, threshold {threshold}"
    )
    lines.append(f"{ATTRIBUTION}")
    return "\n".join(lines)


def _finding_dict(finding: Finding) -> dict:
    data = {
        "rule_id": finding.rule_id,
        "severity": finding.severity.value,
        "title": finding.title,
        "message": finding.message,
        "remediation": finding.remediation,
        "source": finding.source,
        "syscall": finding.syscall,
        "rule_index": finding.rule_index,
        "evidence": finding.evidence,
    }
    if finding.syscall is None:
        data.pop("syscall")
    if finding.rule_index is None:
        data.pop("rule_index")
    return data


def render_json(results: Sequence[AnalysisResult], fail_on: Severity | None) -> str:
    """Render deterministic machine-readable JSON."""
    profile_entries: list[dict] = []
    total_counts = {severity.value: 0 for severity in Severity}
    for result in results:
        passed, maximum = verdict(result, fail_on)
        for severity, count in result.counts().items():
            total_counts[severity] += count
        profile_entries.append(
            {
                "source": result.profile.source,
                "default_action": result.profile.default_action,
                "default_action_enforcement": result.profile.default_info.enforcement,
                "architectures": list(result.profile.enabled_architectures()),
                "summary": result.summary,
                "findings": [_finding_dict(finding) for finding in result.findings],
                "verdict": {
                    "passed": passed,
                    "max_severity": maximum,
                    "threshold": None if fail_on is None else fail_on.value,
                },
            }
        )
    passed, maximum = overall_verdict(results, fail_on)
    document = {
        "tool": "baysoz-syscallgate",
        "version": __version__,
        "attribution": ATTRIBUTION,
        "homepage": PROJECT_URL,
        "profiles": profile_entries,
        "summary": {
            "profiles": len(results),
            "findings": sum(len(result.findings) for result in results),
            "counts": total_counts,
        },
        "verdict": {
            "passed": passed,
            "max_severity": maximum,
            "threshold": None if fail_on is None else fail_on.value,
        },
    }
    return json.dumps(document, indent=2, ensure_ascii=False)


def _sarif_rules(findings: Sequence[Finding]) -> tuple[list[dict], dict[str, int]]:
    used = sorted({finding.rule_id for finding in findings})
    rules: list[dict] = []
    index: dict[str, int] = {}
    for position, rule_id in enumerate(used):
        meta = RULE_META.get(rule_id)
        if meta is None:
            continue
        index[rule_id] = position
        rules.append(
            {
                "id": meta.rule_id,
                "name": meta.name,
                "shortDescription": {"text": meta.short_description},
                "fullDescription": {"text": meta.full_description},
                "defaultConfiguration": {"level": meta.default_level},
                "help": {
                    "text": meta.full_description,
                    "markdown": meta.full_description,
                },
                "properties": {
                    "tags": list(TAGS),
                    "attribution": ATTRIBUTION,
                },
            }
        )
    return rules, index


def render_sarif(results: Sequence[AnalysisResult], fail_on: Severity | None) -> str:
    """Render SARIF 2.1.0 with one run per profile."""
    runs: list[dict] = []
    for result in results:
        rules, index = _sarif_rules(result.findings)
        sarif_results: list[dict] = []
        for finding in result.findings:
            sarif_results.append(
                {
                    "ruleId": finding.rule_id,
                    "ruleIndex": index.get(finding.rule_id, 0),
                    "level": _SARIF_LEVEL[finding.severity],
                    "message": {"text": finding.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.source},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                    "properties": {
                        "severity": finding.severity.value,
                        "syscall": finding.syscall,
                        "ruleIndex": finding.rule_index,
                        "evidence": finding.evidence,
                        "attribution": ATTRIBUTION,
                    },
                }
            )
        passed, maximum = verdict(result, fail_on)
        runs.append(
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-syscallgate",
                        "semanticVersion": __version__,
                        "version": __version__,
                        "informationUri": PROJECT_URL,
                        "rules": rules,
                        "properties": {"attribution": ATTRIBUTION},
                    }
                },
                "results": sarif_results,
                "properties": {
                    "profile": result.profile.source,
                    "defaultAction": result.profile.default_action,
                    "attribution": ATTRIBUTION,
                    "passed": passed,
                    "maxSeverity": maximum,
                    "threshold": None if fail_on is None else fail_on.value,
                },
            }
        )
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
        "properties": {
            "tool": "baysoz-syscallgate",
            "attribution": ATTRIBUTION,
            "homepage": PROJECT_URL,
        },
    }
    return json.dumps(document, indent=2, ensure_ascii=False)

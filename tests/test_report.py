"""Renderer tests for baysoz-syscallgate — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

from baysoz_syscallgate.analysis import analyze
from baysoz_syscallgate.model import AnalysisResult, Severity
from baysoz_syscallgate.parser import load_profile
from baysoz_syscallgate.report import render_json, render_sarif, render_text

FIXTURES = Path(__file__).parent / "fixtures"


def _result(name: str) -> AnalysisResult:
    parsed = load_profile(FIXTURES / name)
    assert parsed.profile is not None
    return analyze(parsed.profile, parsed.findings)


def test_json_report_is_valid_and_attributed() -> None:
    result = _result("adversarial.json")
    document = json.loads(render_json([result], Severity.HIGH))
    assert document["tool"] == "baysoz-syscallgate"
    assert document["attribution"] == "Baysöz Labs <baysozlabs@proton.me>"
    assert document["profiles"][0]["source"].endswith("adversarial.json")
    assert document["verdict"]["passed"] is False
    assert document["summary"]["findings"] == len(result.findings)
    assert document["profiles"][0]["findings"][0]["rule_id"].startswith("BSG")


def test_json_report_passes_clean_profile() -> None:
    result = _result("hardened.json")
    document = json.loads(render_json([result], Severity.HIGH))
    assert document["verdict"]["passed"] is True
    assert document["summary"]["findings"] == 0


def test_sarif_report_is_valid() -> None:
    result = _result("adversarial.json")
    document = json.loads(render_sarif([result], Severity.HIGH))
    assert document["version"] == "2.1.0"
    assert "$schema" in document
    assert document["properties"]["attribution"] == "Baysöz Labs <baysozlabs@proton.me>"
    run = document["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "baysoz-syscallgate"
    rule_ids = {rule["id"] for rule in driver["rules"]}
    assert rule_ids
    for item in run["results"]:
        assert item["ruleId"] in rule_ids
        assert item["level"] in {"error", "warning", "note"}
        assert item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith(
            "adversarial.json"
        )


def test_sarif_clean_profile_has_no_results() -> None:
    result = _result("hardened.json")
    document = json.loads(render_sarif([result], Severity.HIGH))
    assert document["runs"][0]["results"] == []
    assert document["runs"][0]["properties"]["passed"] is True


def test_text_report_contains_attribution_and_verdict() -> None:
    result = _result("adversarial.json")
    text = render_text([result], Severity.HIGH)
    assert "Baysöz Labs <baysozlabs@proton.me>" in text
    assert "OVERALL: FAIL" in text
    assert "BSG004" in text


def test_text_report_clean_verdict() -> None:
    result = _result("hardened.json")
    text = render_text([result], Severity.HIGH)
    assert "OVERALL: PASS" in text


def test_text_report_respects_min_severity() -> None:
    result = _result("adversarial.json")
    text = render_text([result], Severity.HIGH, min_severity=Severity.CRITICAL)
    assert "BSG001" not in text
    assert "BSG004" in text

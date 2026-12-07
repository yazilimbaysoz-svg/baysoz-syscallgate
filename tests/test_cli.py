"""CLI tests for baysoz-syscallgate — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from baysoz_syscallgate.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"


def test_version_is_attributed(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert "baysoz-syscallgate 1.0.0" in output
    assert ATTRIBUTION in output


def test_help_is_attributed(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert ATTRIBUTION in output
    assert "scan" in output
    assert "catalog" in output


def test_scan_hardened_passes(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["scan", str(FIXTURES / "hardened.json")])
    assert code == 0
    assert "OVERALL: PASS" in capsys.readouterr().out


def test_scan_adversarial_fails_gate(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["scan", str(FIXTURES / "adversarial.json"), "--fail-on", "high"])
    assert code == 1
    output = capsys.readouterr().out
    assert "OVERALL: FAIL" in output
    assert "BSG004" in output


def test_scan_fail_on_none_disables_gate(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        ["scan", str(FIXTURES / "adversarial.json"), "--fail-on", "none"]
    )
    assert code == 0
    assert "OVERALL: PASS" in capsys.readouterr().out


def test_scan_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        ["scan", str(FIXTURES / "adversarial.json"), "--format", "json", "--fail-on", "high"]
    )
    assert code == 1
    document = json.loads(capsys.readouterr().out)
    assert document["tool"] == "baysoz-syscallgate"
    assert document["attribution"] == ATTRIBUTION


def test_scan_sarif_output(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        ["scan", str(FIXTURES / "hardened.json"), "--format", "sarif"]
    )
    assert code == 0
    document = json.loads(capsys.readouterr().out)
    assert document["version"] == "2.1.0"
    assert document["runs"][0]["results"] == []


def test_scan_writes_output_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    destination = tmp_path / "report.json"
    code = main(
        [
            "scan",
            str(FIXTURES / "adversarial.json"),
            "--format",
            "json",
            "--output",
            str(destination),
        ]
    )
    assert code == 1
    assert capsys.readouterr().out == ""
    document = json.loads(destination.read_text(encoding="utf-8"))
    assert document["verdict"]["passed"] is False


def test_scan_directory(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    shutil.copy(FIXTURES / "hardened.json", tmp_path / "profile.json")
    code = main(["scan", str(tmp_path)])
    assert code == 0
    assert "OVERALL: PASS" in capsys.readouterr().out


def test_scan_missing_file_errors(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code = main(["scan", str(tmp_path / "missing.json")])
    assert code == 2
    assert "no such file" in capsys.readouterr().err


def test_scan_empty_directory_errors(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    code = main(["scan", str(tmp_path)])
    assert code == 2
    assert "no *.json" in capsys.readouterr().err


def test_scan_invalid_json_errors(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    path = tmp_path / "broken.json"
    path.write_text("{oops", encoding="utf-8")
    code = main(["scan", str(path)])
    assert code == 2
    assert "invalid JSON" in capsys.readouterr().err


def test_catalog_text(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["catalog"])
    assert code == 0
    output = capsys.readouterr().out
    assert "bpf" in output
    assert ATTRIBUTION in output


def test_catalog_json(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["catalog", "--format", "json"])
    assert code == 0
    document = json.loads(capsys.readouterr().out)
    assert document["count"] > 0
    names = {entry["name"] for entry in document["entries"]}
    assert "bpf" in names
    assert document["attribution"] == ATTRIBUTION

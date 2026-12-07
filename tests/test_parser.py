"""Parser and schema tests for baysoz-syscallgate — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_syscallgate.model import ProfileError
from baysoz_syscallgate.parser import load_profile, parse_profile

FIXTURES = Path(__file__).parent / "fixtures"


def _ids(result) -> set[str]:
    return {finding.rule_id for finding in result.findings}


def test_parse_minimal_profile() -> None:
    result = parse_profile({"defaultAction": "SCMP_ACT_ERRNO"})
    assert result.profile is not None
    assert result.profile.default_action == "SCMP_ACT_ERRNO"
    assert result.profile.rules == ()
    assert result.findings == []


def test_parse_oci_bundle() -> None:
    document = json.loads((FIXTURES / "oci-config.json").read_text(encoding="utf-8"))
    result = parse_profile(document, "oci-config.json")
    assert result.profile is not None
    assert result.profile.default_action == "SCMP_ACT_ERRNO"
    assert result.profile.enabled_architectures() == ("SCMP_ARCH_X86_64",)
    assert len(result.profile.rules) == 1


def test_load_profile_reads_disk() -> None:
    result = load_profile(FIXTURES / "hardened.json")
    assert result.profile is not None
    assert result.profile.source.endswith("hardened.json")


def test_load_profile_rejects_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ProfileError):
        load_profile(path)


def test_load_profile_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ProfileError):
        load_profile(tmp_path / "missing.json")


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"linux": {}},
        {"syscalls": []},
        {"defaultAction": "SCMP_ACT_ALLOW", "linux": {"seccomp": "nope"}},
    ],
)
def test_unusable_documents_raise(document: object) -> None:
    with pytest.raises(ProfileError):
        parse_profile(document)


@pytest.mark.parametrize(
    "default",
    [None, 3, "SCMP_ACT_BOGUS"],
)
def test_invalid_default_action_raises(default: object) -> None:
    with pytest.raises(ProfileError):
        parse_profile({"defaultAction": default})


def test_unknown_rule_action_is_a_finding() -> None:
    result = parse_profile(
        {
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [{"names": ["read"], "action": "SCMP_ACT_BOGUS"}],
        }
    )
    assert "BSG012" in _ids(result)
    assert result.profile is not None
    assert result.profile.rules == ()


def test_invalid_syscall_name_is_a_finding() -> None:
    result = parse_profile(
        {
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [{"names": ["Open At"], "action": "SCMP_ACT_ALLOW"}],
        }
    )
    assert "BSG013" in _ids(result)
    assert result.profile is not None
    assert result.profile.rules == ()


def test_duplicate_name_is_a_finding_but_rule_survives() -> None:
    result = parse_profile(
        {
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [{"names": ["read", "read"], "action": "SCMP_ACT_ALLOW"}],
        }
    )
    assert "BSG015" in _ids(result)
    assert result.profile is not None
    assert result.profile.rules[0].names == ("read",)


def test_empty_names_is_a_finding() -> None:
    result = parse_profile(
        {
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [{"names": [], "action": "SCMP_ACT_ALLOW"}],
        }
    )
    assert "BSG007" in _ids(result)


def test_bad_argument_index_and_operator() -> None:
    result = parse_profile(
        {
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [
                {
                    "names": ["read"],
                    "action": "SCMP_ACT_ALLOW",
                    "args": [
                        {"index": 9, "op": "SCMP_CMP_EQ", "value": 1},
                        {"index": 0, "op": "SCMP_CMP_WAT", "value": 1},
                    ],
                }
            ],
        }
    )
    assert "BSG008" in _ids(result)


def test_bad_errno_type_is_a_finding() -> None:
    result = parse_profile(
        {
            "defaultAction": "SCMP_ACT_ERRNO",
            "defaultErrnoRet": "EPERM",
            "syscalls": [{"names": ["read"], "action": "SCMP_ACT_ERRNO", "errnoRet": None}],
        }
    )
    assert "BSG003" in _ids(result)


def test_unknown_architecture_is_a_finding() -> None:
    result = parse_profile(
        {
            "defaultAction": "SCMP_ACT_ERRNO",
            "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_VAX"],
            "archMap": [
                {"architecture": "SCMP_ARCH_X86_64", "subArchitectures": ["SCMP_ARCH_X86"]}
            ],
        }
    )
    assert "BSG018" in _ids(result)
    assert result.profile is not None
    assert result.profile.enabled_architectures() == ("SCMP_ARCH_X86_64",)


def test_arch_map_derives_enabled_architectures() -> None:
    result = parse_profile(
        {
            "defaultAction": "SCMP_ACT_ERRNO",
            "archMap": [
                {
                    "architecture": "SCMP_ARCH_X86_64",
                    "subArchitectures": ["SCMP_ARCH_X86"],
                }
            ],
        }
    )
    assert result.profile is not None
    assert result.profile.enabled_architectures() == (
        "SCMP_ARCH_X86_64",
        "SCMP_ARCH_X86",
    )


def test_malformed_conditions_are_findings() -> None:
    result = parse_profile(
        {
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [
                {
                    "names": ["read"],
                    "action": "SCMP_ACT_ALLOW",
                    "includes": "CAP_SYS_ADMIN",
                    "excludes": {"caps": "CAP_SYS_ADMIN"},
                }
            ],
        }
    )
    assert "BSG013" in _ids(result)


def test_adversarial_fixture_parses() -> None:
    result = load_profile(FIXTURES / "adversarial.json")
    assert result.profile is not None
    assert result.profile.default_action == "SCMP_ACT_ALLOW"
    assert len(result.profile.rules) >= 8

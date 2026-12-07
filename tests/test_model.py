"""Model-level tests for baysoz-syscallgate — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from baysoz_syscallgate.model import (
    ACTIONS,
    KNOWN_ARCHITECTURES,
    MAX_ARG_INDEX,
    SEVERITY_RANK,
    Severity,
    downgrade,
    resolve_action,
)


def test_actions_cover_all_documented_tokens() -> None:
    expected = {
        "SCMP_ACT_KILL",
        "SCMP_ACT_KILL_PROCESS",
        "SCMP_ACT_KILL_THREAD",
        "SCMP_ACT_TRAP",
        "SCMP_ACT_ERRNO",
        "SCMP_ACT_TRACE",
        "SCMP_ACT_LOG",
        "SCMP_ACT_ALLOW",
        "SCMP_ACT_NOTIFY",
    }
    assert expected <= set(ACTIONS)


def test_action_enforcement_classes() -> None:
    assert resolve_action("SCMP_ACT_ALLOW").permits is True
    assert resolve_action("SCMP_ACT_LOG").permits is True
    assert resolve_action("SCMP_ACT_ERRNO").blocks is True
    assert resolve_action("SCMP_ACT_KILL").blocks is True
    assert resolve_action("SCMP_ACT_NOTIFY").mediated is True
    assert resolve_action("SCMP_ACT_TRACE").mediated is True


def test_kill_alias_resolves_to_kill_thread() -> None:
    assert resolve_action("SCMP_ACT_KILL").name == "SCMP_ACT_KILL_THREAD"


def test_unknown_action_is_none() -> None:
    assert resolve_action("SCMP_ACT_BOGUS") is None


def test_severity_rank_is_ordered() -> None:
    assert SEVERITY_RANK[Severity.INFO] < SEVERITY_RANK[Severity.CRITICAL]
    assert SEVERITY_RANK[Severity.HIGH] > SEVERITY_RANK[Severity.MEDIUM]


def test_downgrade_saturates_at_info() -> None:
    assert downgrade(Severity.CRITICAL) is Severity.HIGH
    assert downgrade(Severity.LOW) is Severity.INFO
    assert downgrade(Severity.INFO) is Severity.INFO


def test_architecture_and_argument_bounds() -> None:
    assert "SCMP_ARCH_X86_64" in KNOWN_ARCHITECTURES
    assert "SCMP_ARCH_LOONGARCH64" in KNOWN_ARCHITECTURES
    assert MAX_ARG_INDEX == 5

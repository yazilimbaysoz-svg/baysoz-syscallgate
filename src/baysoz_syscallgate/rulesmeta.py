"""Stable rule identifiers and human descriptions for SARIF and documentation.

Baysöz Labs <baysozlabs@proton.me>
https://github.com/yazilimbaysoz-svg/baysoz-syscallgate
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleMeta:
    """Metadata rendered into SARIF rule descriptors."""

    rule_id: str
    name: str
    short_description: str
    full_description: str
    default_level: str


RULE_META: dict[str, RuleMeta] = {
    "BSG001": RuleMeta(
        "BSG001",
        "PermissiveDefaultAction",
        "The default seccomp action does not hard-deny unknown syscalls.",
        "A permissive or merely mediated default action means syscalls outside the explicit "
        "ruleset reach the kernel. Use SCMP_ACT_ERRNO, SCMP_ACT_TRAP or "
        "SCMP_ACT_KILL_PROCESS as the default and allow-list only required syscalls.",
        "error",
    ),
    "BSG002": RuleMeta(
        "BSG002",
        "ErrnoOnUnsupportedAction",
        "An errno value is attached to an action that cannot consume it.",
        "SCMP_ACT_ALLOW, SCMP_ACT_LOG, SCMP_ACT_KILL_* and SCMP_ACT_NOTIFY do not consume an "
        "errno. Conforming runtimes reject errnoRet on these actions; some runtimes silently "
        "ignore it, which hides a misconfiguration.",
        "warning",
    ),
    "BSG003": RuleMeta(
        "BSG003",
        "InvalidErrno",
        "An errno value is outside the valid kernel range.",
        "Errno return values must be in the range 1..4095. Zero and values above 4095 are not "
        "valid errno values.",
        "error",
    ),
    "BSG004": RuleMeta(
        "BSG004",
        "DangerousSyscallReachable",
        "A syscall that materially widens the attack surface is reachable.",
        "The reachability engine reports syscalls that can execute under a non-blocking "
        "enforcement path. The catalog records the category and rationale so findings can be "
        "reviewed rather than blindly suppressed.",
        "error",
    ),
    "BSG005": RuleMeta(
        "BSG005",
        "ConflictingSyscallActions",
        "One syscall has rules with different actions.",
        "When overlapping argument chains carry different actions, libseccomp composition is "
        "order-sensitive. The effective action is ambiguous and should be made explicit.",
        "warning",
    ),
    "BSG006": RuleMeta(
        "BSG006",
        "RedundantRule",
        "A rule repeats the profile default action.",
        "A rule whose action and errno match the default action cannot change behaviour and "
        "should be removed.",
        "note",
    ),
    "BSG007": RuleMeta(
        "BSG007",
        "EmptySyscallRule",
        "A rule has no usable syscall names.",
        "An empty rule is dead configuration and usually signals a generation bug.",
        "note",
    ),
    "BSG008": RuleMeta(
        "BSG008",
        "InvalidArgumentFilter",
        "A syscall argument filter is structurally invalid.",
        "Argument indexes must be 0..5, operators must be documented SCMP_CMP_* tokens and "
        "values must be unsigned 64-bit integers.",
        "error",
    ),
    "BSG009": RuleMeta(
        "BSG009",
        "IneffectiveArgumentFilter",
        "An argument filter is dead or over-broad.",
        "MASKED_EQ compares (arg & value) against valueTwo. A zero mask either matches every "
        "value or can never match, and datum bits outside the mask can never match.",
        "warning",
    ),
    "BSG010": RuleMeta(
        "BSG010",
        "UnreachableArchitectureRule",
        "A rule is scoped to architectures the profile does not enable.",
        "includes.arches that does not intersect the enabled architecture set makes the rule "
        "dead configuration.",
        "warning",
    ),
    "BSG011": RuleMeta(
        "BSG011",
        "X32AbiEnabled",
        "The x32 ABI is enabled.",
        "The x32 ABI uses a parallel syscall numbering space. Filters written only for x86_64 "
        "have historically been bypassed through x32 syscall numbers.",
        "warning",
    ),
    "BSG012": RuleMeta(
        "BSG012",
        "UnknownAction",
        "A rule uses an unknown seccomp action.",
        "Unknown SCMP_ACT_* tokens prevent deterministic analysis and are typically rejected "
        "by the runtime.",
        "error",
    ),
    "BSG013": RuleMeta(
        "BSG013",
        "MalformedProfile",
        "The profile contains a malformed field.",
        "Malformed structure cannot be analyzed deterministically and may be rejected or "
        "silently ignored by the runtime.",
        "error",
    ),
    "BSG015": RuleMeta(
        "BSG015",
        "DuplicateSyscallName",
        "A syscall name is repeated inside one rule.",
        "Duplicate names add no semantics and usually signal a generated profile bug.",
        "note",
    ),
    "BSG016": RuleMeta(
        "BSG016",
        "MissingArchitectureSet",
        "The profile does not declare architectures.",
        "Without an explicit architecture set the runtime applies its native default, so "
        "multi-architecture behaviour is not reproducible.",
        "note",
    ),
    "BSG018": RuleMeta(
        "BSG018",
        "UnknownArchitecture",
        "An architecture token is not recognized.",
        "Unrecognized SCMP_ARCH_* tokens cannot be evaluated and may be dropped by the "
        "runtime.",
        "warning",
    ),
}

TAGS: tuple[str, ...] = ("security", "appsec", "seccomp", "container", "red-team")

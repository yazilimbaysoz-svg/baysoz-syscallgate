"""Core data model for the seccomp conformance oracle.

Baysöz Labs <baysozlabs@proton.me>
https://github.com/yazilimbaysoz-svg/baysoz-syscallgate
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"
PROJECT_URL = "https://github.com/yazilimbaysoz-svg/baysoz-syscallgate"
__version__ = "1.0.0"

MAX_ARG_INDEX = 5
MAX_U64 = (1 << 64) - 1
MIN_ERRNO = 1
MAX_ERRNO = 4095

KNOWN_ARCHITECTURES: frozenset[str] = frozenset(
    {
        "SCMP_ARCH_NATIVE",
        "SCMP_ARCH_X86",
        "SCMP_ARCH_X86_64",
        "SCMP_ARCH_X32",
        "SCMP_ARCH_ARM",
        "SCMP_ARCH_AARCH64",
        "SCMP_ARCH_MIPS",
        "SCMP_ARCH_MIPS64",
        "SCMP_ARCH_MIPS64N32",
        "SCMP_ARCH_MIPSEL",
        "SCMP_ARCH_MIPSEL64",
        "SCMP_ARCH_MIPSEL64N32",
        "SCMP_ARCH_PPC",
        "SCMP_ARCH_PPC64",
        "SCMP_ARCH_PPC64LE",
        "SCMP_ARCH_S390",
        "SCMP_ARCH_S390X",
        "SCMP_ARCH_PARISC",
        "SCMP_ARCH_PARISC64",
        "SCMP_ARCH_RISCV64",
        "SCMP_ARCH_LOONGARCH64",
    }
)

KNOWN_COMPARATORS: frozenset[str] = frozenset(
    {
        "SCMP_CMP_NE",
        "SCMP_CMP_LT",
        "SCMP_CMP_LE",
        "SCMP_CMP_EQ",
        "SCMP_CMP_GE",
        "SCMP_CMP_GT",
        "SCMP_CMP_MASKED_EQ",
    }
)


class Severity(str, Enum):
    """Finding severity ordered from informational to critical."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def downgrade(severity: Severity) -> Severity:
    """Return the next lower severity, saturating at INFO."""
    order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    index = order.index(severity)
    return order[max(0, index - 1)]


@dataclass(frozen=True)
class ActionInfo:
    """Kernel/libseccomp action metadata used by the analysis engine."""

    name: str
    numeric: int
    enforcement: str
    description: str

    @property
    def blocks(self) -> bool:
        return self.enforcement == "block"

    @property
    def permits(self) -> bool:
        return self.enforcement == "permit"

    @property
    def mediated(self) -> bool:
        return self.enforcement == "mediate"


ACTIONS: dict[str, ActionInfo] = {
    "SCMP_ACT_KILL_PROCESS": ActionInfo(
        "SCMP_ACT_KILL_PROCESS", 0x80000000, "block", "kill the whole process"
    ),
    "SCMP_ACT_KILL_THREAD": ActionInfo(
        "SCMP_ACT_KILL_THREAD", 0x00000000, "block", "kill the calling thread"
    ),
    "SCMP_ACT_KILL": ActionInfo("SCMP_ACT_KILL", 0x00000000, "block", "kill the calling thread"),
    "SCMP_ACT_TRAP": ActionInfo(
        "SCMP_ACT_TRAP", 0x00030000, "block", "deliver SIGSYS without running the syscall"
    ),
    "SCMP_ACT_ERRNO": ActionInfo(
        "SCMP_ACT_ERRNO", 0x00050000, "block", "fail the syscall with an errno"
    ),
    "SCMP_ACT_NOTIFY": ActionInfo(
        "SCMP_ACT_NOTIFY", 0x7FC00000, "mediate", "delegate the syscall to a user-notify supervisor"
    ),
    "SCMP_ACT_TRACE": ActionInfo(
        "SCMP_ACT_TRACE", 0x7FF00000, "mediate", "delegate the syscall to a ptrace tracer"
    ),
    "SCMP_ACT_LOG": ActionInfo(
        "SCMP_ACT_LOG", 0x7FFC0000, "permit", "run the syscall and log the match"
    ),
    "SCMP_ACT_ALLOW": ActionInfo(
        "SCMP_ACT_ALLOW", 0x7FFF0000, "permit", "run the syscall"
    ),
}

ACTION_ALIASES: dict[str, str] = {
    "SCMP_ACT_KILL": "SCMP_ACT_KILL_THREAD",
}


def resolve_action(name: str) -> ActionInfo | None:
    """Resolve an action name, accepting the historical KILL alias."""
    canonical = ACTION_ALIASES.get(name, name)
    return ACTIONS.get(canonical)


@dataclass(frozen=True)
class Condition:
    """Architecture, capability and kernel gating for a seccomp rule."""

    caps: tuple[str, ...] = ()
    arches: tuple[str, ...] = ()
    min_kernel: str | None = None

    def applies_to_arch(self, arch: str) -> bool:
        if self.arches and arch not in self.arches:
            return False
        return True

    @property
    def gated(self) -> bool:
        return bool(self.caps or self.arches or self.min_kernel)


@dataclass(frozen=True)
class ArgComparison:
    """One syscall argument comparison from a Docker/OCI seccomp rule."""

    index: int
    op: str
    value: int
    value_two: int = 0

    @property
    def is_masked_eq(self) -> bool:
        return self.op == "SCMP_CMP_MASKED_EQ"


@dataclass(frozen=True)
class Rule:
    """A normalized seccomp syscall rule."""

    index: int
    names: tuple[str, ...]
    action: str
    args: tuple[ArgComparison, ...] = ()
    includes: Condition = field(default_factory=Condition)
    excludes: Condition = field(default_factory=Condition)
    errno_ret: int | None = None
    comment: str | None = None

    @property
    def info(self) -> ActionInfo:
        resolved = resolve_action(self.action)
        if resolved is None:
            raise ValueError(f"unresolved action: {self.action}")
        return resolved

    @property
    def has_args(self) -> bool:
        return bool(self.args)

    def applies_to_arch(self, arch: str) -> bool:
        if self.excludes.arches and arch in self.excludes.arches:
            return False
        return self.includes.applies_to_arch(arch)


@dataclass(frozen=True)
class ArchMapEntry:
    """Docker archMap entry mapping a native architecture to sub-architectures."""

    architecture: str
    sub_architectures: tuple[str, ...] = ()


@dataclass
class Profile:
    """A normalized seccomp profile plus the raw JSON document."""

    source: str
    default_action: str
    default_errno_ret: int | None
    architectures: tuple[str, ...]
    arch_map: tuple[ArchMapEntry, ...]
    rules: tuple[Rule, ...]
    raw: dict

    @property
    def default_info(self) -> ActionInfo:
        resolved = resolve_action(self.default_action)
        if resolved is None:
            raise ValueError(f"unresolved default action: {self.default_action}")
        return resolved

    def enabled_architectures(self) -> tuple[str, ...]:
        if self.architectures:
            return self.architectures
        derived: list[str] = []
        for entry in self.arch_map:
            if entry.architecture not in derived:
                derived.append(entry.architecture)
            for sub in entry.sub_architectures:
                if sub not in derived:
                    derived.append(sub)
        return tuple(derived)

    def effective_default_errno(self) -> int:
        if self.default_errno_ret is None:
            return 1
        return self.default_errno_ret


@dataclass
class Finding:
    """A single deterministic finding with machine-readable evidence."""

    rule_id: str
    severity: Severity
    title: str
    message: str
    remediation: str
    source: str
    syscall: str | None = None
    rule_index: int | None = None
    evidence: dict = field(default_factory=dict)


@dataclass
class AnalysisResult:
    """Aggregated analysis for a single profile."""

    profile: Profile
    findings: list[Finding]
    summary: dict

    @property
    def max_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max((finding.severity for finding in self.findings), key=lambda s: SEVERITY_RANK[s])

    def counts(self) -> dict[str, int]:
        counts = {severity.value: 0 for severity in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts


class ProfileError(ValueError):
    """Raised when an input cannot be interpreted as a seccomp profile."""

    def __init__(self, message: str, source: str = "<input>") -> None:
        super().__init__(f"{source}: {message}")
        self.source = source
        self.message = message

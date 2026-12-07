"""Curated dangerous-syscall catalog used by the reachability analysis.

Every entry is a Linux syscall that materially widens the container attack
surface when it is reachable from untrusted code.  The catalog is deliberately
conservative: it never lists ordinary I/O syscalls and it records the reason
so findings are explainable rather than opaque.

Baysöz Labs <baysozlabs@proton.me>
https://github.com/yazilimbaysoz-svg/baysoz-syscallgate
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from baysoz_syscallgate.model import Severity


@dataclass(frozen=True)
class SyscallRisk:
    """Risk metadata for one dangerous syscall."""

    category: str
    severity: Severity
    rationale: str

    @property
    def gated_by_capability(self) -> str | None:
        return None


def _risk(category: str, severity: Severity, rationale: str) -> SyscallRisk:
    return SyscallRisk(category=category, severity=severity, rationale=rationale)


_CATALOG: dict[str, SyscallRisk] = {
    # --- kernel compromise / arbitrary kernel code paths ---------------------
    "bpf": _risk(
        "kernel-compromise",
        Severity.CRITICAL,
        "BPF program and map operations are a historically privileged kernel attack surface.",
    ),
    "init_module": _risk(
        "kernel-compromise", Severity.CRITICAL, "Loads an arbitrary kernel module."
    ),
    "finit_module": _risk(
        "kernel-compromise", Severity.CRITICAL, "Loads a kernel module from a file descriptor."
    ),
    "delete_module": _risk(
        "kernel-compromise", Severity.CRITICAL, "Unloads a kernel module, changing kernel state."
    ),
    "kexec_load": _risk(
        "kernel-compromise", Severity.CRITICAL, "Loads a replacement kernel image."
    ),
    "kexec_file_load": _risk(
        "kernel-compromise", Severity.CRITICAL, "Loads a signed replacement kernel image."
    ),
    "reboot": _risk("kernel-compromise", Severity.CRITICAL, "Reboots or changes kernel power state."),
    "perf_event_open": _risk(
        "kernel-compromise",
        Severity.HIGH,
        "Exposes performance counters, a frequent kernel information-leak and exploit primitive.",
    ),
    "userfaultfd": _risk(
        "kernel-compromise",
        Severity.HIGH,
        "Userfaultfd has been used to win kernel race conditions and bypass mitigations.",
    ),
    "io_uring_setup": _risk(
        "kernel-compromise",
        Severity.HIGH,
        "io_uring exposes a large, evolving kernel attack surface and bypasses many syscall filters.",
    ),
    "io_uring_enter": _risk(
        "kernel-compromise", Severity.HIGH, "Submits io_uring operations into the kernel."
    ),
    "io_uring_register": _risk(
        "kernel-compromise", Severity.HIGH, "Registers io_uring buffers and files with the kernel."
    ),
    "lookup_dcookie": _risk(
        "kernel-compromise", Severity.MEDIUM, "Leaks kernel path information via dcookies."
    ),
    "syslog": _risk(
        "kernel-compromise", Severity.MEDIUM, "Reads or controls the kernel log ring buffer."
    ),
    "quotactl": _risk(
        "kernel-compromise", Severity.MEDIUM, "Manipulates filesystem quota state."
    ),
    "nfsservctl": _risk(
        "kernel-compromise", Severity.MEDIUM, "Deprecated NFS control interface."
    ),
    # --- isolation escape / namespace and mount operations -------------------
    "mount": _risk(
        "isolation-escape", Severity.HIGH, "Creates or alters filesystem mounts."
    ),
    "umount2": _risk("isolation-escape", Severity.HIGH, "Removes filesystem mounts."),
    "pivot_root": _risk(
        "isolation-escape", Severity.HIGH, "Replaces the root filesystem of the mount namespace."
    ),
    "chroot": _risk(
        "isolation-escape", Severity.MEDIUM, "Changes the process root and can confuse confinement."
    ),
    "setns": _risk(
        "isolation-escape", Severity.HIGH, "Joins a different namespace, escaping the container view."
    ),
    "unshare": _risk(
        "isolation-escape",
        Severity.HIGH,
        "Creates new namespaces and can be a step toward container escape.",
    ),
    "mount_setattr": _risk(
        "isolation-escape", Severity.HIGH, "Changes mount attributes including propagation."
    ),
    "open_tree": _risk(
        "isolation-escape", Severity.HIGH, "Clones or opens a mount tree for later attachment."
    ),
    "move_mount": _risk(
        "isolation-escape", Severity.HIGH, "Attaches a mount tree to a new location."
    ),
    "fsopen": _risk(
        "isolation-escape", Severity.HIGH, "Opens a new filesystem context for mounting."
    ),
    "fsconfig": _risk(
        "isolation-escape", Severity.HIGH, "Configures a filesystem mount context."
    ),
    "fsmount": _risk(
        "isolation-escape", Severity.HIGH, "Creates a mount from a filesystem context."
    ),
    "fspick": _risk(
        "isolation-escape", Severity.HIGH, "Selects an existing filesystem context."
    ),
    "open_by_handle_at": _risk(
        "isolation-escape",
        Severity.HIGH,
        "Opens files by handle and can bypass path-based confinement (needs CAP_DAC_READ_SEARCH).",
    ),
    "name_to_handle_at": _risk(
        "isolation-escape",
        Severity.MEDIUM,
        "Obtains file handles usable with open_by_handle_at.",
    ),
    "pidfd_getfd": _risk(
        "isolation-escape",
        Severity.HIGH,
        "Duplicates a file descriptor from another process.",
    ),
    "ptrace": _risk(
        "isolation-escape",
        Severity.HIGH,
        "Traces and manipulates other processes, enabling credential and memory theft.",
    ),
    "process_vm_readv": _risk(
        "isolation-escape", Severity.HIGH, "Reads another process's memory."
    ),
    "process_vm_writev": _risk(
        "isolation-escape", Severity.HIGH, "Writes another process's memory."
    ),
    "kcmp": _risk(
        "isolation-escape", Severity.MEDIUM, "Compares kernel resources across processes."
    ),
    "keyctl": _risk(
        "privilege-escalation", Severity.HIGH, "Manipulates the kernel keyring and its ACLs."
    ),
    "add_key": _risk(
        "privilege-escalation", Severity.HIGH, "Adds keys to the kernel keyring."
    ),
    "request_key": _risk(
        "privilege-escalation", Severity.HIGH, "Requests keys from the kernel keyring."
    ),
    "fanotify_init": _risk(
        "isolation-escape", Severity.HIGH, "Creates a global filesystem notification group."
    ),
    # --- privileged hardware and kernel interfaces ---------------------------
    "iopl": _risk(
        "privilege-escalation", Severity.HIGH, "Raises the I/O privilege level of the thread."
    ),
    "ioperm": _risk(
        "privilege-escalation", Severity.HIGH, "Grants port I/O permissions to the thread."
    ),
    "vm86": _risk(
        "privilege-escalation", Severity.HIGH, "Enters virtual-8086 mode with privileged semantics."
    ),
    "vm86old": _risk(
        "privilege-escalation", Severity.HIGH, "Legacy virtual-8086 mode entry point."
    ),
    "modify_ldt": _risk(
        "privilege-escalation", Severity.MEDIUM, "Modifies the local descriptor table."
    ),
    "personality": _risk(
        "sandbox-weakener",
        Severity.MEDIUM,
        "Can disable ASLR and change execution personality.",
    ),
    "prctl": _risk(
        "sandbox-weakener",
        Severity.LOW,
        "Broad process-control surface; review argument filtering for risky options.",
    ),
    "seccomp": _risk(
        "sandbox-weakener",
        Severity.LOW,
        "Allows additional seccomp filters; generally only tightens confinement.",
    ),
    # --- power, clocks and host identity -------------------------------------
    "swapon": _risk("isolation-escape", Severity.HIGH, "Enables swap, altering memory isolation."),
    "swapoff": _risk("isolation-escape", Severity.HIGH, "Disables swap, altering memory isolation."),
    "sethostname": _risk(
        "host-identity", Severity.MEDIUM, "Changes the hostname in the UTS namespace."
    ),
    "setdomainname": _risk(
        "host-identity", Severity.MEDIUM, "Changes the NIS domain name."
    ),
    "settimeofday": _risk(
        "host-identity", Severity.MEDIUM, "Changes the system clock."
    ),
    "clock_settime": _risk("host-identity", Severity.MEDIUM, "Changes a system clock."),
    "clock_adjtime": _risk("host-identity", Severity.MEDIUM, "Adjusts the system clock."),
    "adjtimex": _risk("host-identity", Severity.MEDIUM, "Adjusts kernel clock parameters."),
    "acct": _risk("host-identity", Severity.MEDIUM, "Enables or disables process accounting."),
    "vhangup": _risk("host-identity", Severity.LOW, "Hangs up the current terminal."),
    # --- credential manipulation --------------------------------------------
    "setuid": _risk(
        "credential-manipulation", Severity.MEDIUM, "Changes the effective user identity."
    ),
    "setgid": _risk(
        "credential-manipulation", Severity.MEDIUM, "Changes the effective group identity."
    ),
    "setreuid": _risk(
        "credential-manipulation", Severity.MEDIUM, "Changes real and effective user IDs."
    ),
    "setregid": _risk(
        "credential-manipulation", Severity.MEDIUM, "Changes real and effective group IDs."
    ),
    "setresuid": _risk(
        "credential-manipulation", Severity.MEDIUM, "Changes real, effective and saved user IDs."
    ),
    "setresgid": _risk(
        "credential-manipulation", Severity.MEDIUM, "Changes real, effective and saved group IDs."
    ),
    "setfsuid": _risk(
        "credential-manipulation", Severity.MEDIUM, "Changes the filesystem user ID."
    ),
    "setfsgid": _risk(
        "credential-manipulation", Severity.MEDIUM, "Changes the filesystem group ID."
    ),
    "setgroups": _risk(
        "credential-manipulation", Severity.MEDIUM, "Changes the supplementary group list."
    ),
    "capset": _risk(
        "credential-manipulation",
        Severity.MEDIUM,
        "Changes the thread capability sets within the bounding set.",
    ),
    # --- broad primitives frequently used to break sandboxes -----------------
    "socket": _risk(
        "network-primitive",
        Severity.MEDIUM,
        "Allows creating any socket family, including raw and packet sockets when capable.",
    ),
    "setsockopt": _risk(
        "network-primitive", Severity.LOW, "Changes socket behaviour and kernel networking state."
    ),
    "ioctl": _risk(
        "kernel-attack-surface",
        Severity.MEDIUM,
        "A very broad device-control surface with many driver-specific commands.",
    ),
    "fcntl": _risk(
        "kernel-attack-surface",
        Severity.LOW,
        "Broad file-descriptor control surface; some commands affect ownership and locking.",
    ),
    "mknod": _risk(
        "kernel-attack-surface", Severity.MEDIUM, "Creates device nodes and special files."
    ),
    "mknodat": _risk(
        "kernel-attack-surface", Severity.MEDIUM, "Creates device nodes relative to a directory."
    ),
    "membarrier": _risk(
        "kernel-attack-surface",
        Severity.MEDIUM,
        "Issues cross-CPU memory barriers used in some exploitation techniques.",
    ),
    "clone": _risk(
        "isolation-escape",
        Severity.MEDIUM,
        "Creates processes or threads and, with namespace flags, new isolation domains.",
    ),
    "clone3": _risk(
        "isolation-escape",
        Severity.MEDIUM,
        "Extensible process creation that is difficult to constrain with seccomp argument filters.",
    ),
    "mmap": _risk(
        "memory-primitive", Severity.LOW, "Maps memory; relevant to W^X and memory-corruption chains."
    ),
    "mprotect": _risk(
        "memory-primitive", Severity.LOW, "Changes page protections, including making memory executable."
    ),
    "memfd_create": _risk(
        "memory-primitive", Severity.LOW, "Creates anonymous executable-capable files in memory."
    ),
    "execve": _risk(
        "process-execution",
        Severity.LOW,
        "Replaces the process image; ordinary for most containers but relevant to confinement.",
    ),
    "execveat": _risk(
        "process-execution", Severity.LOW, "Executes a program relative to a directory descriptor."
    ),
    "create_module": _risk(
        "kernel-compromise", Severity.MEDIUM, "Deprecated privileged module creation path."
    ),
    "query_module": _risk(
        "kernel-compromise", Severity.MEDIUM, "Deprecated kernel module query interface."
    ),
    "get_kernel_syms": _risk(
        "kernel-compromise", Severity.MEDIUM, "Deprecated kernel symbol export interface."
    ),
    "uselib": _risk(
        "kernel-attack-surface", Severity.LOW, "Legacy shared-library mapping interface."
    ),
}

DOCUMENTED_CONSEQUENCE = (
    "A reachable syscall is not proof of exploitability, but it removes a kernel-enforced "
    "boundary that a red team would otherwise have to cross."
)


def catalog() -> dict[str, SyscallRisk]:
    """Return the dangerous-syscall catalog as an immutable-by-convention mapping."""
    return dict(_CATALOG)


def lookup(name: str) -> SyscallRisk | None:
    """Look up a single syscall name."""
    return _CATALOG.get(name)


def dangerous_names() -> Iterable[str]:
    """Iterate over catalogued syscall names in deterministic sorted order."""
    return iter(sorted(catalog()))


def categories() -> dict[str, list[str]]:
    """Group catalogued hosts by risk category."""
    grouped: dict[str, list[str]] = {}
    for name, risk in sorted(catalog().items()):
        grouped.setdefault(risk.category, []).append(name)
    return grouped

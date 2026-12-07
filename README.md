# baysoz-syscallgate

**Offline OCI/Docker seccomp conformance and privilege-escalation oracle with
deterministic text, JSON and SARIF 2.1.0 CI gates.**

**Baysöz Labs** `<baysozlabs@proton.me>` · [appsec-redteam]

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-syscallgate/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-syscallgate/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Dependencies: none](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen.svg)](pyproject.toml)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-informational.svg)](https://json.schemastore.org/sarif-2.1.0.json)

`baysoz-syscallgate` reads a seccomp profile as **data**, models the effective
kernel boundary, and fails CI when the profile is malformed, contradictory, or
lets catalogue dangerous syscalls (`bpf`, `ptrace`, `mount`, `io_uring_*`,
`keyctl`, …) reach the kernel.

It is designed for the appsec-redteam pipeline: offline, deterministic, zero
runtime dependencies, no daemon, no local LLM. It pairs with profile
**generators** (`oci-seccomp-bpf-hook`, `harpoon`, `go2seccomp`) and runtime
**enforcers** (runc, crun, youki); it does not replace either.

---

## Why

Seccomp profiles are generated, copied and hand-edited, then rarely validated
before they are loaded. Live ecosystem issues show the failure modes:

- runc and youki accepted `errnoRet` on `SCMP_ACT_ALLOW` even though the OCI
  runtime-spec says such profiles must be rejected.
- Kubernetes deployments are denied because `seccompProfile` is declared at the
  container level while policy requires the pod level.
- `SCMP_ACT_LOG` is being discussed as a default action, but logged syscalls
  still execute.

See [`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md) for live `gh search`
evidence and the competitive gap.

## Install

```bash
uv venv
uv pip install -e .
# or, from a wheel/registry once published:
# uv pip install baysoz-syscallgate
```

Requires Python 3.13+. Runtime dependencies: **none**.

## Usage

```bash
# Scan one or more profiles or OCI bundles
baysoz-syscallgate scan seccomp.json
baysoz-syscallgate scan oci-bundle/config.json deploy/profiles/*.json
baysoz-syscallgate scan ./profiles --fail-on high

# Machine-readable evidence
baysoz-syscallgate scan seccomp.json --format json
baysoz-syscallgate scan seccomp.json --format sarif --output seccomp.sarif

# Inspect the dangerous-syscall catalog
baysoz-syscallgate catalog
baysoz-syscallgate catalog --format json
```

Exit codes: `0` pass, `1` gate failure, `2` usage/parse error.
`--fail-on none` disables the gate while still producing the report.

## Real CLI output

```text
$ baysoz-syscallgate --version
baysoz-syscallgate 1.0.0 — Baysöz Labs <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg/baysoz-syscallgate
```

```text
$ baysoz-syscallgate scan tests/fixtures/hardened.json --fail-on high
baysoz-syscallgate 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
https://github.com/yazilimbaysoz-svg/baysoz-syscallgate
gate threshold: high | display threshold: info

== tests/fixtures/hardened.json ==
default=SCMP_ACT_ERRNO (block) rules=1 syscalls=40 architectures=SCMP_ARCH_X86_64
No findings at or above info.

Findings: 0 critical, 0 high, 0 medium, 0 low, 0 info
Verdict: PASS (threshold high, max severity info)

OVERALL: PASS — 1 profile(s), 0 finding(s), max severity info, threshold high
Baysöz Labs <baysozlabs@proton.me>
```

The adversarial fixture intentionally contains a permissive default, an x32
architecture, `errnoRet` on `SCMP_ACT_ALLOW`, invalid errno and argument values,
an unreachable architecture rule, a dead MASKED_EQ condition, duplicate names
and conflicting actions. It fails the gate:

```text
$ baysoz-syscallgate scan tests/fixtures/adversarial.json --fail-on high
baysoz-syscallgate 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
https://github.com/yazilimbaysoz-svg/baysoz-syscallgate
gate threshold: high | display threshold: info

== tests/fixtures/adversarial.json ==
default=SCMP_ACT_ALLOW (permit) rules=10 syscalls=11 architectures=SCMP_ARCH_X86_64, SCMP_ARCH_X32

CRITICAL BSG004  Default action exposes dangerous syscalls
  via=default enforcement=permit category=aggregate count=80
  the profile default action reaches 80 catalogued dangerous syscalls, including: acct, add_key, adjtimex, capset, chroot, clock_adjtime, clock_settime, clone, clone3, create_module, delete_module, execve, execveat, fcntl, finit_module ...
  fix: Adopt a denying default action and allow-list only the syscalls the workload actually needs.

CRITICAL BSG004 [bpf] Dangerous syscall is reachable
  via=rule enforcement=permit rule_indices=[0] category=kernel-compromise
  bpf is reachable through permit rule(s) [0]: BPF program and map operations are a historically privileged kernel attack surface.
  fix: Deny the syscall in the default action or add an argument-filtered deny rule that is strictly stronger than the permissive path.

HIGH     BSG001  Permissive default action
  enforcement=permit
  defaultAction is SCMP_ACT_ALLOW (run the syscall); every syscall that is not explicitly denied reaches the kernel.
  fix: Use SCMP_ACT_ERRNO, SCMP_ACT_TRAP or SCMP_ACT_KILL_PROCESS as the default and allow-list only the syscalls the workload needs.

HIGH     BSG003 [ioctl] #2 Invalid rule errno
  errnoRet=99999 is outside the valid errno range 1..4095.
  fix: Use a valid positive errno such as 1 (EPERM) or 13 (EACCES).

... (23 findings total: 2 critical, 6 high, 5 medium, 10 low) ...

Findings: 2 critical, 6 high, 5 medium, 10 low, 0 info
Verdict: FAIL (threshold high, max severity critical)

OVERALL: FAIL — 1 profile(s), 23 finding(s), max severity critical, threshold high
Baysöz Labs <baysozlabs@proton.me>
```

## Architecture

```text
              ┌──────────────┐
  JSON file → │   parser.py  │ → Profile + structural findings
              └──────┬───────┘
                     ▼
              ┌──────────────┐
              │ analysis.py  │ → conformance, conflicts, reachability
              └──────┬───────┘
                     ▼
              ┌──────────────┐
              │  report.py   │ → text | JSON | SARIF 2.1.0
              └──────────────┘
```

- **parser** accepts a bare Docker/OCI seccomp object or an OCI
  `config.json` with `linux.seccomp`.
- **analysis** validates actions, errno, argument filters and architecture
  scope, detects conflicting actions, and computes fail-closed dangerous-syscall
  reachability.
- **report** renders deterministic text, JSON and SARIF 2.1.0.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the semantics, including
`SCMP_CMP_MASKED_EQ` (`value` = mask, `valueTwo` = datum) and the reachability
decision procedure.

## Rules

| ID | Severity | Meaning |
| --- | --- | --- |
| `BSG001` | high / medium | Permissive or merely mediated default action |
| `BSG002` | medium / low | `errnoRet` on an action that cannot consume it |
| `BSG003` | high | Errno outside `1..4095` |
| `BSG004` | catalog | Dangerous syscall reachable (aggregate or per rule) |
| `BSG005` | medium | Conflicting actions for one syscall |
| `BSG006` | low | Rule repeats the default action |
| `BSG007` | low | Empty syscall rule |
| `BSG008` | high | Invalid argument filter |
| `BSG009` | medium / low | Ineffective or dead argument filter |
| `BSG010` | medium | Rule unreachable on every enabled architecture |
| `BSG011` | medium | x32 ABI enabled |
| `BSG012` | high | Unknown action |
| `BSG013` | medium | Malformed profile field |
| `BSG015` | low | Duplicate syscall name |
| `BSG016` | info | No architecture set declared |
| `BSG018` | medium | Unknown architecture token |

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff semgrep

uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run semgrep --config p/default --error .
```

CI runs the same gates on Python 3.13 and self-scans both fixtures.

## Security

The oracle treats profiles as untrusted data, never loads a filter, never
executes profile content, and performs no network access. See
[`SECURITY.md`](SECURITY.md) for the threat model and disclosure process.

## License

MIT — see [`LICENSE`](LICENSE).

**Baysöz Labs** `<baysozlabs@proton.me>` · https://github.com/yazilimbaysoz-svg/baysoz-syscallgate

No legal entity suffixes are used.

# PLAN — baysoz-syscallgate

**Maintainer:** Baysöz Labs `<baysozlabs@proton.me>`
**Division:** appsec-redteam
**Target:** v1.0.0 (2026)

## Objective

Ship a production-grade, offline oracle that determines whether an OCI/Docker
seccomp profile is conformant and whether catalogued dangerous syscalls are
reachable, then fails CI with deterministic text, JSON or SARIF 2.1.0.

## Scope

### In scope

- Docker/OCI seccomp profile parsing and structural validation.
- OCI runtime bundle `config.json` (`linux.seccomp`) extraction.
- Action semantics, errno validation, argument-filter validation.
- MASKED_EQ mask/datum analysis using libseccomp `(arg & datum_a) == datum_b`.
- Conflicting-action detection per syscall with architecture scoping.
- Reachability of a curated dangerous-syscall catalog (fail-closed).
- Architecture/x32 analysis and dead-rule detection.
- CLI: `scan`, `catalog`, `--version`, `--help`, `--format`, `--fail-on`,
  `--min-severity`, `--output`.
- SARIF 2.1.0, JSON and text renderers.
- Tests, CI, docs, MIT license, attribution.

### Out of scope

- Generating profiles from traces or syscall lists.
- Loading filters or executing untrusted profiles.
- Reimplementing kernel BPF verification.
- Network access, daemons, databases, local LLMs.

## Milestones

| # | Milestone | Acceptance |
| ---: | --- | --- |
| 1 | Model + catalog | Actions, conditions, severity, 50+ dangerous syscalls with rationale. |
| 2 | Parser | Bare profile and OCI bundle; structural findings; fatal errors isolated. |
| 3 | Analysis | Rules BSG001–BSG018 implemented with witnesses. |
| 4 | Renderers | Deterministic text, JSON, SARIF 2.1.0. |
| 5 | CLI | Two commands, documented exit codes, attribution in `--version`/`--help`. |
| 6 | Quality | `pytest`, `ruff E,F,W,S,B`, `semgrep p/default --error` all clean. |
| 7 | Tribunal | Live adversarial runs pass unanimous review. |
| 8 | Release | GitHub public repo, topics, `.factory-result.json`. |

## Acceptance criteria

1. `uv venv && uv pip install -e . && uv pip install pytest` succeeds.
2. `uv run pytest -q` passes with no failures.
3. `ruff check --select E,F,W,S,B .` reports zero findings.
4. `semgrep --config p/default --error .` reports zero findings.
5. Adversarial fixture produces the expected rule IDs and exit code 1.
6. Hardened fixture produces zero findings and exit code 0.
7. JSON and SARIF outputs parse as valid JSON; SARIF has version `2.1.0`.
8. Every public artifact attributes Baysöz Labs `<baysozlabs@proton.me>`.
9. No stubs, TODOs or simulated behavior in the shipped code.

## Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Kernel/libseccomp semantics drift | Encode documented semantics; cite OCI spec and libseccomp behavior in `docs/ARCHITECTURE.md`. |
| False positives under ambiguous composition | Fail-closed reachability plus explicit `BSG005` conflict findings. |
| Catalog staleness | Catalog is data, not code paths; adding an entry is a one-line change with a test. |
| Output nondeterminism | No timestamps, sorted findings, fixed JSON order; asserted in tests. |
| Supply-chain risk in CI | Zero runtime dependencies; only dev tooling installed in CI. |

## Delivery

- Public repository: `yazilimbaysoz-svg/baysoz-syscallgate`
- Runtime: Python 3.13+, zero dependencies
- License: MIT
- Attribution: Baysöz Labs `<baysozlabs@proton.me>`

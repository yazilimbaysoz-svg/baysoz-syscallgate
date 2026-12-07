# Changelog

All notable changes to this project are documented here.
Format follows Keep a Changelog; versioning follows Semantic Versioning.

**Maintainer:** Baysöz Labs `<baysozlabs@proton.me>`

## [1.0.0] — 2026-12-07

### Added

- Offline parser for Docker/OCI seccomp profiles and OCI `config.json`
  (`linux.seccomp`) bundles.
- Structural validation with stable findings `BSG007`, `BSG008`, `BSG012`,
  `BSG013`, `BSG015` and `BSG018`.
- Action enforcement model for `KILL_PROCESS`, `KILL_THREAD`, `TRAP`, `ERRNO`,
  `NOTIFY`, `TRACE`, `LOG` and `ALLOW`.
- Errno conformance checks (`BSG002`, `BSG003`), including the invalid
  `errnoRet`-on-`SCMP_ACT_ALLOW` pattern reported against runc and youki.
- Argument-filter analysis using libseccomp `(arg & datum_a) == datum_b`
  semantics, including over-broad and dead MASKED_EQ conditions (`BSG009`).
- Conflicting-action detection with architecture scoping (`BSG005`).
- Fail-closed dangerous-syscall reachability over a curated 50+ entry catalog
  (`BSG004`), with capability/architecture/kernel witnesses.
- Architecture analysis: x32 ABI (`BSG011`), dead architecture scope
  (`BSG010`) and missing architecture set (`BSG016`).
- Redundant-rule detection (`BSG006`).
- Deterministic text, JSON and SARIF 2.1.0 renderers.
- CLI commands `scan` and `catalog` with `--format`, `--output`, `--fail-on`
  and `--min-severity`.
- GitHub Actions CI running pytest, ruff (`E,F,W,S,B`) and Semgrep
  (`p/default --error`).

### Security

- No network access, no subprocess execution, no dynamic evaluation.
- Runtime has zero third-party dependencies.

### Attribution

- Every public artifact attributes Baysöz Labs `<baysozlabs@proton.me>`.

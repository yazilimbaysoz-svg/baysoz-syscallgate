# Security policy — baysoz-syscallgate

**Maintainer:** Baysöz Labs `<baysozlabs@proton.me>`

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | yes |

## Reporting a vulnerability

Email **baysozlabs@proton.me** with:

- affected version (`baysoz-syscallgate --version`),
- a minimal profile or SARIF excerpt that reproduces the issue,
- the observed and expected behaviour,
- whether you believe the issue can cause a security gate to fail open.

Please do not open a public issue for a vulnerability that lets the oracle miss
a dangerous path or misclassify an enforcement action. We will acknowledge the
report and coordinate disclosure.

## Threat model

`baysoz-syscallgate` reads untrusted JSON profiles as **data**. It does not:

- load or install a seccomp filter,
- execute any code from the profile,
- invoke subprocesses, shells, `eval`, `exec`, `pickle` or dynamic imports,
- access the network,
- read environment secrets or write outside the requested output path.

The principal security property is **fail-closed analysis**: reachability is an
over-approximation, so an ambiguous profile is more likely to be reported than
silently accepted. A defect that causes a dangerous syscall to be treated as
blocked when it is reachable is security-relevant and should be reported.

## Hardening notes for operators

- Pin the tool version in CI so rule IDs and semantics are reproducible.
- Treat `BSG004` at `high`/`critical` as a release blocker unless a reviewed
  exception exists.
- Run the oracle on the *generated* profile in the same commit that changes it.
- Do not suppress `BSG005` blindly; resolve conflicting actions explicitly.

## Dependency posture

The runtime has **zero** third-party dependencies. Development and CI use
`pytest`, `ruff` and `semgrep` only.

## Attribution

Baysöz Labs `<baysozlabs@proton.me>` — no legal entity suffixes are used.

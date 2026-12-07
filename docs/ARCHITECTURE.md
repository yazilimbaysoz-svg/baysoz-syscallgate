# Architecture

**Project:** `baysoz-syscallgate`
**Maintainer:** Baysöz Labs `<baysozlabs@proton.me>`

## 1. Pipeline

```
              ┌──────────────┐
  JSON file → │   parser.py  │ → Profile + structural findings (BSG007/008/012/013/015/018)
              └──────┬───────┘
                     ▼
              ┌──────────────┐
              │ analysis.py  │ → default-action, errno, conflict, argument,
              │              │   reachability and architecture findings
              └──────┬───────┘
                     ▼
              ┌──────────────┐
              │  report.py   │ → text | JSON | SARIF 2.1.0
              └──────────────┘
```

`catalog.py` supplies the curated dangerous-syscall metadata. `model.py` holds
the dataclasses, action table and severity ordering. `rulesmeta.py` holds the
stable SARIF rule descriptors.

## 2. Modules

| Module | Responsibility |
| --- | --- |
| `model.py` | `ActionInfo`, `Condition`, `ArgComparison`, `Rule`, `ArchMapEntry`, `Profile`, `Finding`, `AnalysisResult`, severity ordering, attribution. |
| `catalog.py` | Curated dangerous syscalls with category, severity and rationale. |
| `parser.py` | Accepts a bare Docker/OCI seccomp object or an OCI `config.json` with `linux.seccomp`. Normalizes and validates structure. |
| `analysis.py` | Deterministic conformance and reachability checks. |
| `rulesmeta.py` | Stable rule IDs, names and SARIF descriptors. |
| `report.py` | Text, JSON and SARIF 2.1.0 renderers. |
| `cli.py` | `scan` and `catalog` commands, exit codes, path expansion. |

## 3. Input model

A profile is normalized into:

- `default_action` and optional `default_errno_ret`
- `architectures` (authoritative when present)
- `arch_map` (used to derive enabled architectures when `architectures` is
  absent, matching Docker's `archMap` convention)
- a tuple of `Rule` objects, each with deduplicated names, an action, argument
  comparisons, include/exclude conditions and an optional `errnoRet`

Only documents that cannot be interpreted at all raise `ProfileError` (exit
code 2). Recoverable defects become findings so the gate still explains itself.

## 4. Seccomp semantics encoded

### 4.1 Action enforcement

| Action | Enforcement | Blocks execution |
| --- | --- | --- |
| `SCMP_ACT_KILL_PROCESS` | block | yes |
| `SCMP_ACT_KILL` / `SCMP_ACT_KILL_THREAD` | block | yes |
| `SCMP_ACT_TRAP` | block | yes |
| `SCMP_ACT_ERRNO` | block | yes |
| `SCMP_ACT_NOTIFY` | mediate | only if a supervisor exists |
| `SCMP_ACT_TRACE` | mediate | only if a tracer intervenes |
| `SCMP_ACT_LOG` | permit | no (the syscall runs) |
| `SCMP_ACT_ALLOW` | permit | no |

`SCMP_ACT_LOG` is treated as permit on purpose: "logged" is not "denied".

### 4.2 Argument comparisons

For non-masked operators (`NE`, `LT`, `LE`, `EQ`, `GE`, `GT`) the comparison
uses `value`; `valueTwo` is ignored.

For `SCMP_CMP_MASKED_EQ`, the OCI field `value` is the **mask** and `valueTwo`
is the **datum**. libseccomp evaluates `(arg & datum_a) == datum_b`, where the
OCI translation maps `value → datum_a` and `valueTwo → datum_b`. Therefore:

- `mask == 0, datum == 0` matches every value (over-broad filter).
- `mask == 0, datum != 0` can never match (dead filter).
- any datum bit outside the mask can never match (dead filter).

### 4.3 Action composition

The kernel returns the lowest action value when filters are stacked
(`SCMP_ACT_KILL_PROCESS` is the signed-lowest and therefore strictest). Within a
single generated profile the composition of *identical argument chains carrying
different actions* is order-sensitive in libseccomp. The oracle does not claim a
single winner; it emits `BSG005` and keeps the conservative reachability answer.

## 5. Reachability model (fail-closed)

For each catalogued syscall, rules are partitioned into:

- **unconditional** rules (no argument comparisons)
- **conditional** rules (argument comparisons present)

Given the enabled architecture set, a rule is applicable when its includes and
excludes permit at least one enabled architecture. Capability and kernel
conditions are treated as satisfiable (worst case).

Decision procedure:

1. If an applicable **unconditional blocking** rule exists and no unconditional
   non-blocking rule exists, the syscall is blocked.
2. If an applicable **unconditional non-blocking** rule exists, the syscall is
   reachable (permit if any such rule is `ALLOW`/`LOG`, else mediate).
3. Otherwise the default action decides. A non-blocking default makes every
   syscall reachable. A blocking default is escaped only by an applicable
   conditional non-blocking rule.

This is an over-approximation by design. It never misses a boundary that a
reviewer would need to see; it may ask for review of an ambiguous boundary.
Findings record the witness: rule indices, enforcement class, category,
rationale and any capability/architecture/kernel gating.

When the default action alone exposes dangerous syscalls, they are aggregated
into one `BSG004` finding with the full list in `evidence.syscalls`, keeping
reports readable without hiding data.

## 6. Architecture handling

- `architectures` is authoritative when present.
- When absent, `archMap` entries and their sub-architectures are derived.
- `SCMP_ARCH_X32` triggers `BSG011`: the x32 ABI has a parallel syscall
  numbering space and a documented bypass history.
- `includes.arches` that does not intersect the enabled set triggers `BSG010`
  (dead rule).
- Unknown architecture tokens become `BSG018` and are not evaluated.

## 7. Determinism and security

- No network, subprocesses, `eval`, `exec`, `pickle` or dynamic imports.
- No timestamps, random IDs or environment-dependent ordering.
- Findings sorted by severity, rule ID, syscall and rule index.
- JSON keys are emitted in a fixed order.
- SARIF contains one run per profile with stable rule descriptors.
- Input is untrusted data; the tool never executes it and never loads a filter.

## 8. Exit codes

| Code | Meaning |
| ---: | --- |
| `0` | Gate passed (max severity below `--fail-on`, or `--fail-on none`). |
| `1` | Gate failed. |
| `2` | Usage, read or parse error. |

## 9. Extension points

- Add catalog entries in `catalog.py`; severity and rationale are mandatory.
- Add a rule by allocating a new `BSG###` ID in `rulesmeta.py`, emitting it from
  `analysis.py`, and covering it in `tests/`.
- Add a renderer without touching analysis; findings are format-agnostic.

---

Baysöz Labs `<baysozlabs@proton.me>`.

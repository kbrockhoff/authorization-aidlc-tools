---
status: accepted
date: 2026-12-12
decision-makers: Kevin Brockhoff
supersedes: ADR-0001 consequence "Implementation language → Rust" (intent open question #6)
---

# ADR-0003: Implementation Language: Python

## Context and Problem Statement

ADR-0001 chose Cedar as the source language. As a consequence, it chose
Rust as the implementation language. The reason given was that the
analysis tools (SymCC, type-aware partial evaluation, partial
evaluation) are Rust crates with no official bindings for other
languages.

The owner wants the production code in Python. Is that viable, and at
what cost?

## Decision Drivers

- Formal verification stays the primary method (intent G3). Changing
  the language must not lower any assurance level.
- **The spikes are evidence.** All four language spikes, the ReBAC/Keto
  spike, the Dogwood spike and the AgentCore probe were written in
  Python. They drove the pinned `cedar` CLI and `dogwood-cli` as
  subprocesses, and reached every proof result in ADR-0001.
- Several components fit Python better:
  - our own SMT encoding of the Google UAP CEL subset (`z3-solver`);
  - Keto and cloud SDKs (`boto3`, Google client libraries);
  - the audit-report tooling.
- The performance budget is lint plus verify on the reference policy in
  under 10 seconds (intent §10). The spikes measured 7–30 ms per SymCC
  query, and about 0.3 s for all invariants.

## Decision

**Production code is Python (3.13+), packaged with `uv`, and checked
with `ruff`, `pyright` and `pytest`.**

The Cedar and Dogwood analysis tools are used as **pinned external
executables**, behind a single adapter package:

| Tool | Used for | Pinned |
|---|---|---|
| `cedar` (cedar-policy-cli, features `analyze,experimental`) | validate, authorize, `symcc`, `tpe`, `translate-policy` / `translate-schema` (the JSON AST used by the IR front end) | 4.15.0 |
| `cvc5` | SymCC's solver | 1.3.1 |
| `dogwood` (`dogwood-cli`) | `check-parse`, `lower` | 1.2.1 |
| `z3-solver` (Python package) | our UAP CEL encoding; optional second-solver re-check of exported SMT-LIB | locked in `uv.lock` |

### Rules for the adapter

- **The only boundary.** No other module spawns these tools. The
  adapter returns typed results: decision, determining policies, proved
  / refuted / unknown / error, counterexample. It never returns raw
  text.
- **Fail closed on parsing.** Output the adapter does not recognise is
  an `error` result, never a pass. The CLI exits 0 even when a property
  is refuted (ADR-0001), so the adapter classifies by output, not by
  exit code.
- **Version check.** At startup, the adapter checks each tool's version
  against the pins and refuses to run on a mismatch. The audit report
  records the versions and binary digests (`toolchain`).
- **Golden tests.** These pin the CLI output formats, so an upgrade
  that changes a format fails CI instead of being misread.

### Fallback: a small Rust helper

If the CLI turns out to be insufficient, we add one small Rust binary,
and only that. Expected reasons:

- structured counterexamples;
- proof certificates or SMT-LIB export from SymCC (intent OQ #4);
- the Dogwood syntax tree for lint (`authztools-3z7`).

The helper would expose that one capability as JSON, through the same
adapter. Everything else stays in Python. The decision to add it is
made per capability and recorded in the bead that needs it.

## Consequences

- **Distribution.** pip cannot install `cedar`, `cvc5` or `dogwood`. The
  MVP documents and checks them as prerequisites, plus a
  `tools/install-toolchain` script that installs the pinned versions
  into a project-local directory, as the spikes already do. Bundling
  the binaries in platform wheels is a later option.
- **Dogwood lint.** `dogwood lower` emits lowered Cedar, not the Dogwood
  syntax tree. `authztools-3z7` needs either a parser for the restricted
  temporal profile (in Python, for example with Lark), or the Rust
  helper fallback. The bead decides which.
- **No in-process Cedar evaluation.** `cedarpy` is third-party and lags
  (4.12 against our 4.15). It may be used for fast in-process
  `authorize` only if its version matches the pin. Otherwise the CLI is
  authoritative.
- **Version skew.** `dogwood-cli` pins Cedar 4.14 while our CLI is 4.15.
  This was already true; it now means two binaries to pin and test
  together.
- **Unchanged:** ADR-0001's language choice, the verification engine
  (SymCC with cvc5), the assurance model and every trust-base entry.
  The audit report lists the external tools exactly as before.
- **Reversibility: high.** The adapter is the only place that touches
  the Cedar tools. Moving a component to Rust later is local to that
  component.

## More Information

- [ADR-0001](0001-source-policy-language.md), Consequences
  (implementation language, now superseded)
- Spikes: [`spikes/policy-language/`](../../spikes/policy-language/),
  [`spikes/platform-probes/`](../../spikes/platform-probes/)
- Intent: [intent.md](../../intent.md) §6 trade-offs, open question #6

# Research: Dogwood (temporal extension of Cedar)

Desk research for [ADR-0001](../adr/0001-source-policy-language.md)
revision 1. Status as of 2026-12-12.

The repo was read at commit `eea59a03` (2026-12-08) of
https://github.com/dogwood-policy/dogwood. In the citations, "repo:path"
means a file in that repo, and `DG` means
`https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/`.

**OBSERVED** marks behaviour we measured with dogwood-cli 1.2.1 in
[spikes/policy-language/dogwood](../../spikes/policy-language/dogwood/findings.md).

This doc supersedes the summary in
[agentcore-policy.md §11.4](agentcore-policy.md). That summary overstated
Dogwood's scope: the output effects are AgentCore-only.

## 1. Provenance and governance

| Item | Finding | Source |
|---|---|---|
| Owner | GitHub org `dogwood-policy` (created 2026-07-23). AWS-authored: "Copyright Amazon.com, Inc. or its affiliates." Commits are mirrored from internal development by a publish bot | repo:NOTICE, git log |
| Relation to Cedar or CNCF | None. It is **not** in the `cedar-policy` org or in CNCF. It vendors cedar-lean v4.14.0 and pins `cedar-policy = "=4.14.0"` | repo:dogwood-language/Cargo.toml |
| License | Apache-2.0 | GitHub API |
| Releases | v1.0 (2026-10-13) through **v1.2.1 (2026-12-03)**. crates.io `dogwood-cli` 1.2.1 | GitHub releases, crates.io |
| Maturity | 4 contributors. The README says the interpreter is "**not intended for production use**". Three engines exist: the reference engine, a local engine, and AgentCore | repo:README.md, repo:dogwood-docs/guide/articles/formal-semantics.md |
| Normative semantics | The Lean 4 spec: "Any conforming temporal engine must produce these verdicts." No standards body | repo:dogwood-docs/guide/04-temporal-expressions.md |
| Announcements | https://aws.amazon.com/blogs/opensource/introducing-dogwood-runtime-verification-for-ai-agents/ | |

## 2. Temporal language

- **Clauses.** `when|unless temporal { … }`. A temporal block may also
  appear inline inside a `when`.
- **Connectives and binders.**
  - Connectives: `&&`, prefix `!`, infix `since`. **There is no `||`.**
  - Binders: `exists (x: T).` and `tp(t)`.
  - Aggregates: `count for (…). where φ` and `sum v for (…). where φ`,
    which may appear only as comparison operands.
  - Windows: `within <int>(s|m|h|d)`.

  Source: repo:dogwood-docs/guide/08-formal-specification.md §2.
- **Semantics.** A past-only, bounded fragment of metric first-order
  temporal logic (MFOTL), evaluated at decision point *i* over the
  history 0..*i*.
  - `formerly within W b`: `b` held at some *j* with ts(i)−ts(j) ≤ W.
    The window is closed and sliding.
  - `l since within W r`: an anchor *j* in the window where `r` held,
    with `l` holding throughout (j, i].
  - `count` and `sum` deduplicate over the `for` domain, so include
    `(t: Timepoint)` to count occurrences.

  Source: repo:04-temporal-expressions.md.
- **Events.**
  - Each tool call produces `request`, `response` and `error` events.
  - A `request` is recorded **even when it is denied**, and the current
    request counts.
  - Time is stamped at ingestion as `max(clock, last+1)`, in ns.

  Sources: `DG`policy-temporal-authoring.html, `DG`policy-temporal.html,
  repo:dogwood-lean/README.md. **OBSERVED:** denied attempts count toward
  `count`.
- **Sessions (AgentCore).**
  - The session ID comes from the caller in
    `x-amzn-bedrock-agentcore-policy-session-id`. On authenticated
    gateways it is bound to the principal.
  - Idle timeout is 24 h.
  - Adding or updating a temporal policy invalidates open sessions (the
    next request gets HTTP 409).
  - The docs say: "A party that can send its own session ID to the
    gateway can reset the count."

  Sources: `DG`policy-session-based-temporal.html,
  `DG`example-policies-temporal.html. **OBSERVED** in replay.
- **Limits (AgentCore).** At most 20 temporal policies per engine, 3
  operators per policy, and a 24 h window. Source: `DG`policy-temporal.html.
- **Failure behaviour.**
  - Guardrails fail closed.
  - Whether AgentCore fails open or closed when the history store is
    unavailable is **UNVERIFIED**; it is not documented.

## 3. Lowering and proofs

- **How `dogwood lower` works.**
  - It emits one Cedar policy per rule.
  - Each temporal block becomes `context.policy_<i>__temporal_<n>`, a
    **required `Bool`** in the augmented schema.
  - Provider (guardrail) calls become `context.providers.*`.

  Source: repo:08-formal-specification.md §4. **OBSERVED:** the output
  validates under Cedar 4.15 strict mode. Slot names are positional.
- **Lean proofs** (Lean 4.34.0, no `sorry`):
  - `isAuthorized_lower`: Cedar on the lowered rule with the slots filled
    equals Dogwood's decision.
  - Dogwood conservatively extends Cedar.
  - The evaluator decides the semantics.

  Source: repo:dogwood-lean/Dogwood/Thm/Lowering.lean.
- **Not proved:**
  - the parser, macros and the frontend (only differentially tested);
  - that the Rust crate matches the spec (conformance tests);
  - output effects.
- **No tooling proves trace-level properties** of a user policy, such as
  "at most N per window".

## 4. Tooling

- **Install:** `cargo install dogwood-cli` (edition 2024).
- **Commands:**
  - `format`
  - `check-parse`
  - `validate --policy-schema [--event-schema --providers --macros]`
  - `lower --emit cedar-policies|cedar-schema|cedar-json|both`
  - `replay --trace` (a stateful offline evaluator that prints a verdict
    for each time point)
  - `explain`
  - `schema`
- **Bindings:** Python, WASM, and an LSP.
- **Limitations (OBSERVED):**
  - The `replay` trace syntax cannot express entity **tags**, so
    AgentCore-style `getTag` policies need a rewritten variant for replay.
  - `tp(t)` placed outside the `formerly` operator parses silently with a
    different meaning (spike defect TP1).

## 5. Guardrails and output effects

- **Guardrails.** In the reference language, `guardrails` is sugar for a
  plain `when` with provider calls. Results are non-deterministic.
  AgentCore's own analysis "cannot interpret a guardrail condition".
  Source: `DG`policy-guardrails-in-policies.html.
- **Output effects** (`suppressOutput`, `interruptOutput`,
  `redactOutput`, `redactInput`) are **AgentCore-only**. The reference
  grammar has only `permit` and `forbid`.

## 6. Other targets

- **No temporal or session-history attributes:**
  - Lake Formation;
  - Google Agent Gateway UAP CEL
    (https://docs.cloud.google.com/gemini-enterprise-agent-platform/govern/policies/cel-attributes-uap);
  - Ory Keto (§2 of [ory-keto.md](ory-keto.md)).
- **Consequence:** temporal leaves are untranslatable on all of these
  targets. The fail-closed folding (permit slot → false, forbid slot →
  true) is proved sound by SymCC in the spike.

## 7. Related literature

- Basin et al., *Monitoring metric first-order temporal properties*,
  J.ACM 2015, https://doi.org/10.1145/2699444 (MonPoly).
- Hublet, Basin, Krstić, *Real-time MFOTL enforcement*, ESORICS 2022.
- Bertino et al., *TRBAC*, ACM TISSEC 2001 (**UNVERIFIED** citation
  details).

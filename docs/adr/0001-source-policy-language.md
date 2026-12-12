---
status: accepted
date: 2026-12-11
revised: 2026-12-12 (revision 1: Dogwood temporal profile, ReBAC, Ory Keto target)
decision-makers: Kevin Brockhoff
---

# ADR-0001: Source Policy Language

## Context and Problem Statement

The tooling described in [intent.md](../../intent.md) needs one policy
language as the reviewed source of truth for fine-grained authorization.
That language is linted, formally verified to have no access holes, and
translated to three initial targets, plus a fourth added in revision 1:

1. AWS Lake Formation (LF-Tags, tag-expression grants, data cells
   filters) and IAM roles
2. Amazon Bedrock AgentCore Policy (Cedar) on AgentCore Gateway
3. Google Cloud Gemini Enterprise Agent Platform: IAM Unified Access
   Policies (CEL conditions) and authz policies on Agent Gateway
4. *(Revision 1)* Ory Keto: a Zanzibar-style relationship-based (ReBAC)
   engine, using OPL namespaces and relation tuples

Which language should it be? Revision 1 also asks two more questions:
- Can the language express Zanzibar-style ReBAC?
- Can it carry the temporal (session-history) conditions that
  AgentCore enforces through Dogwood?

The choice drives the verifier design (intent G3, which prefers formal
proof), the shape of the generated audit report (G3b), and how much
translation work each target needs (G4–G5).

## Decision Drivers

The criteria come from the intent goals, and the weights were fixed
**before** any candidate was evaluated. Every score must cite evidence:
a source document or a spike artifact under `spikes/policy-language/`.

### Gates (pass/fail)

A candidate that fails any gate is excluded, whatever its score.

| ID | Gate | Rationale | How assessed |
|---|---|---|---|
| GATE-1 | **Precise semantics.** Evaluation semantics are specified precisely enough (formal semantics, a normative spec, or a reference implementation with a spec) to encode in a solver without guessing | No formal verification without defined meaning (G3) | Desk research (.3) |
| GATE-2 | **Expressive enough.** Can express the reference scenario in `spikes/policy-language/inputs/`: attribute-based data access with column- and row-level conditions, *and* tool-call authorization with parameter conditions | G1, G4 | Spike |
| GATE-3 | **Analyzable fragment.** A decidable (or at least solver-tractable) subset of the language exists that covers the reference scenario, and lint can enforce that subset | G3: formal proof preferred | Desk research, confirmed in spike |
| GATE-4 | **Open.** The spec and at least one evaluator are openly licensed, and using the language needs no proprietary service | Longevity, no lock-in | Desk research |

**Standards status is a weighted criterion, not a gate.** OPA/Rego,
OpenFGA, SAPL and Cerbos are in scope at the project owner's request,
and none of them is a standards-body specification. A gate would
exclude them before any evidence is gathered. Instead the language's
standing is scored (W4), together with how widely it is actually used.

### Weighted criteria

Each criterion is scored 0–5 and multiplied by its weight. Weights sum
to 100, so the maximum score is 500.

| ID | Criterion | Weight | Notes |
|---|---|---|---|
| W1 | **Formal analyzability and verification tooling** | **25** | Top weight, per intent G3. Covers: existing SMT encodings or verified analyzers; produces counterexamples; can prove policy equivalence or subsumption (needed for G5 soundness and G6 access diffs); how large the decidable fragment is |
| W2a | Translation fit: Lake Formation / IAM | 7 | Allow-only target. How naturally the language's permit/deny maps to tag expressions and data cells filters; constructs that cannot be translated |
| W2b | Translation fit: AgentCore Policy (Cedar) | 7 | Cedar is native here, so other languages need a translator to Cedar |
| W2c | Translation fit: Google Agent Gateway (IAM UAP + CEL) | 6 | Tests whether the IR is really neutral. Languages that already use CEL get credit |
| W3 | **Audit evidence** | 10 | Intent G3b. Can produce proof artifacts and per-rule traceability, and can explain decisions ("why is X allowed?") |
| W4 | Standards status and adoption | 10 | 5 = ratified by a standards body and widely deployed; 3 = ratified with little use, *or* de-facto standard (CNCF graduated, many production users); 1 = single-vendor open source |
| W5 | Tooling maturity | 10 | Parser, validator, test framework, and formatter/LSP; availability in candidate implementation languages (Go, Rust, Python, Kotlin) |
| W6 | Human readability and reviewability | 8 | Can a security reviewer or data steward read a policy diff and understand who gains access? |
| W7 | LLM authoring accuracy | 7 | How often an AI agent writes valid, correct policy without help, measured in the spike with a fixed prompt set |
| W8 | Community, governance, longevity | 5 | Governance model, release activity, number of maintainers, foundation backing |
| W9 | Interop | 5 | AuthZEN request/response compatibility, CEL compatibility, and whether import/export to other languages exists |

### W1 scoring anchors

W1 dominates the decision, so its scale is anchored:

| Score | Meaning |
|---|---|
| 5 | A published, maintained formal/SMT analysis of the language exists. It proves equivalence and subsumption and returns counterexamples, and it covers the reference scenario |
| 4 | A formal semantics exists and a decidable fragment covers the scenario. We would build the encoding, but the path is documented in the literature |
| 3 | Partial formal tooling exists (for example, finding conflicts only, or analysis bounded to one request at a time). Full proofs need significant new work |
| 2 | Only exhaustive or testing-based analysis is practical. Formal proof needs restricting the language heavily |
| 1 | The language is Turing-complete or close to it, and no practical formal analysis of the needed properties exists |
| 0 | No meaningful static analysis is possible |

### Tie-breaking

If the top two candidates are within 25 points (5%), the one with the
higher W1 wins. If W1 is also tied, the higher W2 total wins.

## Considered Options

Each option is assessed against the gates in authztools-n1f.3 and
spiked if shortlisted.

Desk research for each candidate: `docs/research/candidates/<slug>.md`.
Scores are preliminary until the spikes confirm them.

| Option | Category | GATE-1 semantics | GATE-2 expressive | GATE-3 analyzable | GATE-4 open | Prelim. W1 | Shortlist (proposed) |
|---|---|---|---|---|---|---|---|
| [Cedar](../research/candidates/cedar.md) | CNCF Sandbox (2025-10); native to AgentCore | PASS (Lean formal spec) | PASS (rank ints; columns/rows as entities; row filters via experimental partial eval) | PASS (SymCC + cvc5, proven sound and complete in Lean) | PASS (Apache-2.0) | **5** | **Yes** |
| [XACML 3.0 + ALFA](../research/candidates/xacml-alfa.md) | OASIS standard (XACML); ALFA only a 2015 WD, IETF draft expired | PASS | PASS (rank ints; per-request row/column) | PASS, provisional (published SMT encodings, none maintained) | PASS (AuthzForce Apache-2.0; open ALFA tooling thin) | **4** | **Yes**. Also decide ALFA→XACML 3.0 vs ALFA→ACAL 1.0 (CSD, 2026) |
| [OPA / Rego](../research/candidates/opa-rego.md) | De-facto (CNCF graduated) | UNCERTAIN (no formal semantics; conformance suite) | PASS (partial eval → SQL filters fits P4) | UNCERTAIN (restricted subset plausible; encoder would be ours) | PASS | 2 | **Yes**, as the tooling and expressiveness comparator |
| [Cerbos](../research/candidates/cerbos.md) | Vendor-led open source (pre-1.0) | PASS, marginal (CEL spec; combining in prose) | PASS (PlanResources filter fits P4) | UNCERTAIN, leaning pass (CEL subset; Google CEL Verifier, Z3) | PASS | 2 (→3) | **Yes**, as the CEL comparator (W2c, W9) |
| [NGAC](../research/candidates/ngac.md) | NIST / ANSI INCITS 565 | PASS | UNCERTAIN, likely FAIL (no attribute-value comparison, so A2 bounds can't be stated) | UNCERTAIN | UNCERTAIN (normative standard is sold) | 3 | No. Hits a GATE-2 blocker on A2 |
| [OpenFGA](../research/candidates/openfga.md) | CNCF Incubating | UNCERTAIN | UNCERTAIN, leaning FAIL (no row filters; denies fail open on missing tuples) | UNCERTAIN (holes depend on tuple data) | PASS | 2 | No |
| [SAPL](../research/candidates/sapl.md) | Single-maintainer open source | PASS, marginal (prose) | PASS | UNCERTAIN (must ban its distinctive features) | PASS | 2 | No. Dominated by XACML/ALFA |
| [ODRL](../research/candidates/odrl.md) | W3C Recommendation | UNCERTAIN, leaning FAIL (formal semantics unfinished) | UNCERTAIN (custom Profile needed for nearly everything) | UNCERTAIN, leaning FAIL (no solver analysis) | PASS | 2 | No |

**Spike-design notes from desk research:**
- **Cedar:** check SymCC coverage of the PII/row invariants; whether the
  partial-eval residual can become a Lake Formation data cells filter;
  a proof that the AgentCore-restricted output is a subset of the source
  policy; and solver performance.
- **XACML/ALFA:** our SMT encoding must be cross-checked against
  AuthzForce on the same requests.
- **OPA:** structural deny-overrides enforced by lint; encoding of
  undefined values and conflict errors; and how much effort the encoder
  takes.
- **Cerbos:** deny overrides only within the same role, so P6 needs
  `roles: ["*"]` enforced by lint. The spike must show the
  counterexample when it is missing.

## Evaluation Matrix

Scores come from each spike's `findings.md`
(`spikes/policy-language/<slug>/`). The orchestrator re-ran every
spike's script and the headline results reproduced. Totals were
recomputed from the per-criterion scores. Candidates not shortlisted
were not spiked and are not scored.

| Criterion (weight) | Cedar | OPA/Rego | XACML/ALFA | Cerbos |
|---|---|---|---|---|
| W1 Formal analyzability (25) | **5** | 3 | 4 | 3 |
| W2a Lake Formation (7) | 4 | 4 | 3 | 4 |
| W2b AgentCore (7) | 4 | 3 | 3 | 3 |
| W2c Google (6) | 3 | 3 | 3 | 4 |
| W3 Audit evidence (10) | 4 | 3 | 3 | 3 |
| W4 Standards/adoption (10) | 2 | 3 | 3 | 1 |
| W5 Tooling (10) | 4 | 4 | 2 | 3 |
| W6 Readability (8) | 3 | 3 | 3 | 3 |
| W7 LLM authoring (7)† | 4 | 4 | 3 | 3 |
| W8 Community (5) | 4 | 3 | 2 | 2 |
| W9 Interop (5) | 3 | 2 | 3 | 3 |
| **Total (/500)** | **386** | **319** | **310** | **288** |

† W7 is a proxy in every spike (authoring iterations, plus one blind
trial for OPA), not the fixed prompt-set measurement. Removing W7
entirely leaves the ranking unchanged: Cedar 358, OPA 291, XACML 289,
Cerbos 267.

**Sensitivity.** Cedar leads by 67 points, well beyond the 25-point
tie-break margin. If Cedar's W1 were 4, its total would be 361 and it
would still lead. If W4 (standards) were doubled to 20 and W1 cut to 15,
Cedar would still lead, at 356 vs XACML 300.

### What every spike showed

| | Cedar | OPA/Rego | XACML/ALFA | Cerbos |
|---|---|---|---|---|
| Expected decisions | 36/36 | 36/36 | 36/36 | 36/36 |
| I1–I5 | proved | proved | proved | proved |
| Analyzer | **Maintained SymCC + cvc5, Lean-proved** | Ours (~590 lines), restricted subset | Ours (~440 lines) | Ours (~730 lines) |
| Agreement with real evaluator | n/a (analyzer is proved against the spec) | 36 + 2000 random | 127 + 2000 random | 88 + 3000 random |
| I6 LF / AgentCore / Google | proof / proof / exhaustive | exhaustive / proof* / proof | exhaustive / proof* / proof | exhaustive / proof* / proof |
| Defects X1–X6 | all | all | all | all (X1c/X1d only by proof) |
| Notable hazard | Row filters via experimental partial evaluation; Rust-only analysis | Naturally written Rego escapes the subset; deny-overrides by convention | Ambiguous `and`/`or` spec; single-maintainer tools | Cross-role ALLOW beats DENY; erroring DENY fails open |

\* Sound only if AgentCore numbers have at most 4 decimal places, or
with a stricter bound. See the cross-cutting findings.

### Cross-cutting findings (independent of the language)

1. **AgentCore number handling.** If AgentCore truncates JSON numbers
   to Cedar `decimal` (4 places), `amount ≤ 10000.0` admits
   10000.00009. Three spikes found this; the Cedar spike's proof
   assumed exact decimals. Tracked in `authztools-hl5`.
2. **The platform models are the trust base.** Every I6 result depends
   on hand-written models of Lake Formation, AgentCore and Google
   semantics. They must be validated against live accounts.
3. **Scenario gaps found by the solvers:** negative refund amounts are
   allowed, and A2 keys on the role name rather than on attributes, so
   a contractor with a sales role name can issue refunds.
4. **Google:** A0–A2 were untranslatable in every spike, as expected.
   The role-class design (#8b) recovers A1 only.

## Decision Outcome

**Accepted (2026-12-11): Cedar is the source policy language**, behind a
language-neutral IR. **Revised (2026-12-12):** Cedar, plus a restricted
Dogwood temporal profile where temporal properties are needed. Ory Keto
is added as a target. See [Revision 1](#revision-1-2026-12-12).

Rationale:

- It is the only candidate whose formal analysis is a **maintained,
  formally verified tool** rather than an encoder we would write and
  keep honest by differential testing. That matters most for G3, where
  formal proof is preferred, and G3b, where the audit report needs a
  credible trust base.
- It is native to AgentCore. That target becomes an AST rewrite with a
  SymCC-proved subset relation (I6), rather than a semantic compiler.
- It has the highest total (386), and the margin holds under every
  sensitivity variation tried.

### Consequences

- **Standards status is lost** (W4 = 2 vs 3 for XACML). Mitigation:
  the IR keeps the front end replaceable. An ALFA/XACML front end could
  be added later; the XACML spike shows it is feasible, at the cost of
  owning an encoder.
- ~~**Implementation language → Rust**~~ (intent open question #6).
  SymCC, TPE and partial evaluation are Rust-only. *Superseded by
  [ADR-0003](0003-implementation-language.md): Python, with the Cedar
  analysis tools used as pinned CLIs.*
- **Verification engine → SymCC + cvc5** for the policy and the
  Cedar-expressible targets (open question #4). Our own encoders are
  still needed for target models Cedar can't express: the Google UAP
  CEL subset, and the Lake Formation and AgentCore semantics models.
  These carry differential tests against the live platforms.
- **Known gaps to engineer around:**
  - Row filters come from experimental partial evaluation, outside
    SymCC.
  - A0 is enforced by restating data rules in agent rules (I3 checks
    the restatement).
  - Rules are written once per resource type (Table, Column, Row).
  - SymCC is 0.x, exits 0 on a refuted property, and emits no proof
    certificates. This limits G3b's independently checkable proofs.
- **Reversibility:** moderate. The IR, test corpus, invariants and
  target models are language-neutral and carry over to any front end.
- **Follow-ups:**
  - `authztools-hl5`: AgentCore number handling.
  - `authztools-25e`: Google compensating design.
  - Add the scenario gaps from finding 3 as invariants.
  - The fixed W7 prompt-set measurement was not run before acceptance.
    The ranking does not depend on W7 (see Sensitivity).

## Revision 1 (2026-12-12)

### Trigger

The project owner asked for three changes:

1. Use **Cedar + Dogwood** where temporal properties are needed.
2. Verify that the standard supports **Zanzibar-style ReBAC**.
3. Add **Ory Keto** as a translation target.

The original evaluation did not cover any of these. The original matrix
above is kept as it was scored.

### Evidence

There are two new reproducible spikes (both `run.sh` exit 0) and two
desk-research documents.

| Question | Evidence | Result |
|---|---|---|
| Can Cedar express Zanzibar ReBAC? | [spikes/policy-language/rebac-keto](../../spikes/policy-language/rebac-keto/findings.md), [docs/research/ory-keto.md](../research/ory-keto.md) §4 | **Yes, with a defined encoding.** Every rewrite is covered: union, intersection, exclusion, computed userset, tuple-to-userset (one hop as an attribute path; recursive as data-side `Userset in Userset` edges), nested groups, wildcard. 23/23 expected decisions. RB1–RB7 proved by SymCC for **all** acyclic relationship graphs (under 0.5 s). Source defects S1 and S2 are refuted with synthesised counterexample graphs. **Limit:** recursive rewrites that use `&&` or `!` cannot be written exactly. That matters for importing Zanzibar models, not for Cedar → Keto |
| Can Cedar be translated to Keto? | same spike | **Yes, for the relationship fragment.** Entity-attribute conditions are materialised for a snapshot. `context` and temporal conditions are folded to the stricter constant and reported. I6 is **proved** on a Cedar model of the generated OPL. It is also **exhaustive against a real Keto v26.2.0**: 288 requests, 0 holes, 7 reported gaps. Translator defects K1–K3 are caught by both checks. **K4 is caught only by the live diff** (see hazards) |
| Can Dogwood temporal rules join the source? | [spikes/policy-language/dogwood](../../spikes/policy-language/dogwood/findings.md), [docs/research/dogwood.md](../research/dogwood.md) | **Yes, in a restricted profile.** `dogwood lower` emits plain Cedar with a free `Bool` slot per temporal block, and the Lean proof covers the lowering. SymCC proves D1–D4 for **every** history. The fail-closed folding for targets without temporal support is **proved** sound, and the opposite folding is refuted. 29/29 replayed verdicts match |

### New criteria (Cedar only, not re-weighted)

| ID | Criterion | Cedar score | Basis |
|---|---|---|---|
| W2d | Translation fit to Ory Keto | 4 | One-to-one for relationships, plus proof and live diff. Attribute conditions need materialisation, and depth hazards need engineering |
| W10 | Temporal (session-history) conditions | 3 (with Dogwood) | Lowering proved in Lean and analysable by SymCC. Trace properties are not provable today. Dogwood is AWS-owned, about 2 months old, outside cedar-policy and CNCF, and its interpreter is "not intended for production use" |

**Does the ranking still hold?** This is a desk assessment; the other
candidates were not spiked for ReBAC, Keto or temporal rules.

- **None of them does better on the new requirements:**
  - **XACML/ALFA** has no native hierarchy traversal (it needs PIP
    lookups) and no temporal history.
  - **Cerbos** has no relationship traversal and no temporal history.
  - **OPA/Rego** can traverse graphs with `graph.reachable`, but only
    outside any analyzable subset. It has temporal history only through
    external data.
- **OpenFGA** is ReBAC-native but was excluded at GATE-2, which has not
  changed.
- **Cedar** has the transitive `in`, which SymCC covers, so it is the
  most natural ReBAC fit on the shortlist. Dogwood is the only temporal
  extension with a formal spec and a Cedar lowering.

So the revision strengthens the decision rather than reopening it.

### Revised decision

1. **The source language is Cedar.** A Dogwood temporal profile is
   allowed only in agent-plane rules:
   - **Allowed:** `when temporal { … }` with `formerly`, `since`, and
     `count`/`sum` where `tp(t)` is scoped inside the operator.
   - **Not allowed:** `unless temporal`, negated temporal blocks,
     `previous`, macros, guardrail blocks, and AgentCore output effects.
     Guardrails and output effects stay deployment-side extras outside
     the verified model, as before (intent §5).
   - **Limits:** the AgentCore quotas apply (at most 3 operators per
     policy, 20 temporal policies per engine, and a 24 h window).
   - **Files:** the profile lives in `.dw` files. Rules without temporal
     conditions stay plain `.cedar`.
2. **ReBAC is a supported source pattern.** It uses `Userset` entities
   and hierarchy edges. The IR gains userset relations, declared
   derivation rules for recursive tuple-to-userset (so the edges are
   generated, not hand-written), and leaf polarity.
3. **Ory Keto is the fourth target.** The pipeline: OPL plus tuples, then
   strict mode, then a computed `max_read_depth`, then flattening of
   relations used under negation. Then I6 is checked twice: proved on the
   Cedar model, and diffed exhaustively against a live Keto.
4. **A general translation rule for all targets.** Any condition a target
   cannot evaluate (context, temporal, numeric bounds and so on) is
   folded to the constant that makes the target stricter, and reported.
   That is false for a positive leaf in a permit and true for a positive
   leaf in a forbid. The Dogwood spike proved this folding sound.

### New hazards and consequences

- **Keto v26.2.0 fails OPEN under negation when depth runs out.**
  Observed: a user banned through a 6-deep group chain is allowed at the
  default `max_read_depth` of 5. The default depth also silently denies
  any path deeper than one group hop (51 of the 86 translatable allowed
  requests in the spike).
  - Mitigations: flatten negated relations, compute the depth, and run
    the live diff in CI and drift checks.
  - The model proof alone misses this (translator defect K4).
- **Keto operational gaps:**
  - An invalid OPL file still lets the server start, and every check
    then returns 404.
  - Without strict mode, tuples written on permit names are honoured.
  - There is no wildcard subject, no caveats, and no snaptokens.
  - The write API is unauthenticated.

  Each of these becomes a hole class in intent §8d.
- **Materialised forbids fail open when stale.** That is, an
  attribute-based exception compiled into tuples. Drift detection must
  re-check them whenever relationship or attribute data changes.
- **Temporal caps are bypassable through the caller-chosen session ID**,
  which AgentCore documents and replay confirmed. A history-monotone
  forbid (a rate limit or budget) is therefore defence in depth, not
  access control, unless the session ID is assigned by the server.
  - The lint flags these rules (`DW-SESSION-1`).
  - A permit prerequisite (`DW-SESSION-0`) fails closed on reset.
- **Silent `tp(t)` scoping.** `formerly within W X && tp(t)` validates
  but means something different. Lint rule `DW-TP-1` catches it, and so
  does replay.
- **Assurance for temporal rules:**
  - "Proved modulo history" for single-request properties, using SymCC
    with free slots.
  - "Tested" for trace properties, using Dogwood replay.
  - A bounded-trace SMT encoding is future work.
- **Toolchain.** The `dogwood-cli` 1.2.1 Rust crate is added. It pins
  Cedar 4.14 while we use 4.15. Pin both and watch for skew.
- **IaC.** Dogwood definitions need CloudFormation or CDK, because the
  Terraform AWS provider cannot express them (unchanged from the
  AgentCore research).
- **Reversibility.** This is unchanged. The temporal profile lowers to
  plain Cedar, and Keto is one more pluggable target (G8).

## More Information

- Intent: [intent.md](../../intent.md) §6 and open question #1
- Research: [AgentCore Policy](../research/agentcore-policy.md),
  [Google Agent Gateway](../research/gcp-agent-gateway.md),
  [Ory Keto and Cedar ReBAC](../research/ory-keto.md),
  [Dogwood](../research/dogwood.md)
- Spike inputs: [spikes/policy-language/inputs/](../../spikes/policy-language/inputs/)
- Revision 1 spikes: [rebac-keto](../../spikes/policy-language/rebac-keto/),
  [dogwood](../../spikes/policy-language/dogwood/)
- Tracking: beads epic `authztools-n1f`

# Candidate: SAPL (Streaming Attribute Policy Language)

Desk research for [ADR-0001](../../adr/0001-source-policy-language.md).
Gathered 2026-12-11. All scores are **preliminary** until the spike
(`spikes/policy-language/sapl/`) confirms them. Items marked
**[unverified]** were not confirmed against a primary source.

## Summary

- **What:** An ABAC language and engine (PDP) with XACML-style combining
  algorithms and policy sets. It adds streaming decisions (subscriptions
  re-evaluated as attribute streams change), attribute finders (PIPs),
  obligations, advice, and resource transformations. It has a dedicated
  test DSL with coverage.
  <https://github.com/heutelbeck/sapl-policy-engine> (README)
- **Governance:** A BDFL model with Dominic Heutelbeck as BDFL. He picks
  the maintainers and "has the authority to make all final decisions".
  (`GOVERNANCE.md` in the repo.) No foundation backs it. By the GitHub
  contributors API, heutelbeck has 3,241 commits and the next contributor
  has 202. That is a high bus factor risk.
- **License:** Apache-2.0 (GitHub API, `license.spdx_id`).
- **Maturity and activity:** The repo was created 2018-01. The latest
  tagged release is **v4.1.6 (2026-11-26)**, after v4.1.5 on 2026-11-22.
  The last push was 2026-12-11. 5.0.0 is in development and its changelog
  has many breaking changes (`CHANGELOG-5.0.0.md`). The repo has 62 stars
  and 36 contributors (GitHub API). Academic origin: Heutelbeck, *ETAA
  2019*, <https://link.springer.com/chapter/10.1007/978-3-030-39749-4_4>.

## Gate assessment

### GATE-1 Precise semantics: **PASS (marginal)**

- An ANTLR grammar is published in the repo:
  `sapl-parser/src/main/antlr4/io/sapl/grammar/antlr/SAPLParser.g4`.
- Prose evaluation semantics are reasonably precise. Boolean operators
  use Kleene strong three-valued logic, with errors and `undefined` both
  treated as *unknown*. Evaluation is cost-stratified, but the docs state
  the result does not depend on order.
  <https://github.com/heutelbeck/sapl-policy-engine/blob/master/sapl-documentation/2_11_EvaluationSemantics.md>
- Combining algorithms are specified as voting style × default × error
  handling, with XACML 3.0 extended-indeterminate semantics.
  <https://github.com/heutelbeck/sapl-policy-engine/blob/master/sapl-documentation/2_5_CombiningAlgorithms.md>
- **Caveats:**
  - No formal (denotational or operational) semantics paper was found;
    the web search returned only the ETAA design paper and a SACMAT 2021
    demo.
  - The value model is JSON plus exact decimals, and a large function
    library comes with it. The 5.0 changelog shows that semantics still
    change: number model, regex engine, and `!!x` now being an error.
  - Semantics are pinned per release, not by a stable spec.

### GATE-2 Expressive enough: **PASS (expected; spike to confirm)**

Approach: the subscription is a JSON `subject`/`action`/`resource`/
`environment`. Body conditions are ANDed together. `in`, `any in` and
`all in` exist in the grammar (`SAPLParser.g4` line 150).

- **P1 (ordered classification).** There is no enum ordering. Use a
  rank-map PDP variable, which is constant-folded
  ([2_11](https://github.com/heutelbeck/sapl-policy-engine/blob/master/sapl-documentation/2_11_EvaluationSemantics.md)).
- **P3 / P4 (columns, rows).** There are two options:
  - (a) Model a column as the resource (`resource.column.pii`), which
    gives a plain permit/deny.
  - (b) Use a `sql:queryRewriting` obligation with `columns` projection
    and `criteria` row filters. This is narrowing-only and fail-closed.
    <https://github.com/heutelbeck/sapl-policy-engine/blob/master/sapl-documentation/6_12_QueryRewriting.md>

  (b) is idiomatic, but obligations are opaque JSON payloads. They are
  data, not constraints, so (a) is needed for analysis.
- **P6 / A3 (deny).** Use `deny` policies under `priority deny or deny`.
  **P8 / A4** (default deny, including tools added later) comes from the
  default `deny`.
- **A0 (delegation).** Put the end user in `subject` and the agent in
  `environment`. **A2** is a numeric comparison on `resource.args.amount`.

Sketch (SAPL 4.x syntax per README; not compiled):

```
policy "P1" permit action in ["read","describe"]; resource.domain in subject.domains;
    rank[resource.classification] <= rank[subject.clearance];   // rank = PDP variable
policy "P6" deny subject.employment == "contractor"; resource.classification == "confidential";
policy "A2" permit action == "invoke"; resource.tool == "crm.issue_refund";
    (subject.role in ["sales_analyst_us","sales_analyst_eu"] & resource.args.amount <= 500)
  | (subject.role == "finance_analyst" & resource.args.amount <= 10000);
```

### GATE-3 Analyzable fragment: **UNCERTAIN (leaning PASS with heavy lint)**

- A decidable fragment plausibly exists. It would be subscription field
  access, `==`/`<`/`<=`, `in` over finite literal sets, `&`/`|`/`!`,
  PDP-variable constants, and `priority deny` combining. That maps to
  SMT (LIA plus finite sets or enums) the same way XACML has been encoded
  (for example FACPL, <https://arxiv.org/abs/1612.09339>).
- Lint must reject the following:
  - attribute finders `<...>`, because they are streaming and external
  - most function libraries
  - transforms, filters (`|-`) and regex
  - obligations that the verifier cannot model
- There is no existing lint or subset mechanism. The parser and LSP are
  Java, so we would write the subset check ourselves. The ANTLR grammar
  could be regenerated for Go, Python or Kotlin. [unverified: grammar
  has no Java-only semantic actions]
- Kleene/error semantics add a third value to the encoding. This is
  tractable but non-trivial. `errors abstain` versus `propagate` changes
  the result.
- The `smtdd` package in `sapl-pdp` is a BDD-based policy **index** for
  fast lookup, not a verifier (source header of `SmtddPolicyIndex.java`).

### GATE-4 Open: **PASS**

Apache-2.0 engine, docs in the repo, CLI binary, and no service needed.

## Preliminary weighted evidence

- **W1 (proposed 2/5).**
  - Found: no published formal semantics, no SMT encoding, no
    equivalence or subsumption tooling. The web search found none, and
    the repo tree has no verifier.
  - The test DSL checks decisions, mocks attributes, and has coverage.
    `verify` there only counts function and attribute calls
    ([5_7](https://github.com/heutelbeck/sapl-policy-engine/blob/master/sapl-documentation/5_7_Verification.md)).
  - Formal proof needs a restricted fragment and an encoding we write
    ourselves, with no literature path specific to SAPL. Generic XACML
    encodings help.
  - It might reach 3 only if the spike shows that the XACML encodings
    transfer cleanly.
- **W4 (prelim 1).** Single-maintainer open source, low adoption
  (62 stars), and no standards status.
- **W5 (prelim 2–3).**
  - Strong in Java/Kotlin: parser, LSP (`sapl-language-server`), Maven
    plugin, test DSL with coverage, playground, CLI.
  - Clients only in other languages: .NET, PHP, Python
    (Django/Flask/FastAPI/FastMCP), NestJS (`sapl-documentation/6_*`).
  - No Go, Rust or Python parser. A Kotlin tool would reuse the
    reference implementation directly.
  - 5.0 needs a native regex library, "for now for Linux x86_64"
    (CHANGELOG-5.0.0).
- **W8 (prelim 2).** BDFL, one dominant committer, academic and
  consultancy origin, steady releases. Longevity risk.
- **W9 (prelim 3).**
  - SAPL Node exposes `POST /access/v1/evaluation` as an OpenID
    Authorization API 1.0 (AuthZEN) binding. A PERMIT that carries
    obligations maps to `false`.
    <https://github.com/heutelbeck/sapl-policy-engine/blob/master/sapl-documentation/6_1_HTTPApi.md>
  - No CEL. No import or export to other languages [unverified].

## Spike recommendation

**Shortlist: No (keep as a reference only).** SAPL meets the gates on
paper, but it is likely to score low on W1 (25%), which dominates. W4
and W8 are also weak. Its distinctive strengths do not help an offline
verifier or translator: streaming, PIPs, obligations and transformations
all have to be *banned* by lint to make the language analyzable. After
that restriction, SAPL is close to a JSON-flavored ALFA, without ALFA's
standards standing. If the owner wants it spiked anyway, the spike must
answer:

1. Can the scenario be written with no attribute finders, functions or
   transforms, and does column-as-resource modeling (rather than
   obligations) remain readable?
2. Can Kleene three-valued logic and extended-indeterminate combining be
   encoded in SMT, and how much does the `errors` clause change the
   proofs?
3. How stable are the semantics between 4.x and 5.0, and is there a
   versioned spec to pin the verifier to?
4. Can the ANTLR grammar be used outside Java (Go/Python/Kotlin), and is
   there an AST or JSON export?
5. How would obligations (query rewriting) be checked against Lake
   Formation data cells filters for G5 soundness?

# Candidate: OPA / Rego

Desk research for [ADR-0001](../../adr/0001-source-policy-language.md), done 2026-12-11.
Scores marked **preliminary** are proposals for the spike to confirm or revise.
Items marked *(unverified)* could not be confirmed from a primary source.

## Summary

- **What:** Rego is a declarative language for policies over JSON. The docs say it is "inspired by Datalog" and extends Datalog to structured documents.
  Open Policy Agent (OPA) is the reference evaluator. Rego is a general-purpose policy language, not one built for authorization.
  <https://www.openpolicyagent.org/docs/policy-language>
- **Governance:** OPA is a CNCF **graduated** project. In August 2025 Apple hired the core maintainers (Hinrichs, Sandall, Koponen and several of Styra's engineers).
  The project said this changed nothing in governance or licensing, and the only maintainer change was their employer, from Styra to Apple.
  <https://openpolicyagent.org/blog/note-from-teemu-tim-and-torin-to-the-open-policy-agent-community-2dbbfe494371>,
  <https://osohq.com/post/opa-maintainers-join-apple-oss-community-to-maintain-styra-products>
- **Concentration risk:** In the current `MAINTAINERS.md`, **every maintainer of the `opa` repo is employed by Apple** (Eknert, Narkar, Egan, Renatus, Hinrichs, Sandall).
  Google and Microsoft maintainers cover Gatekeeper only.
  <https://github.com/open-policy-agent/opa/blob/main/MAINTAINERS.md>
- **License:** Apache-2.0 <https://github.com/open-policy-agent/opa>
- **Maturity and activity:** OPA 1.x. The latest releases are v1.23.2 (2026-12-09), v1.23.1 (2026-12-09) and v1.23.0 (2026-11-26). The repo has about 12.6k stars and was pushed 2026-12-11.
  <https://github.com/open-policy-agent/opa/releases>

## Gate assessment

### GATE-1 Precise semantics: **UNCERTAIN** (conditional pass for a restricted fragment)

- **What exists:**
  - An EBNF grammar in the Policy Reference <https://www.openpolicyagent.org/docs/policy-reference>
  - A prose semantics in the Policy Language guide
  - A reference implementation (Go)
  - A YAML conformance suite in the OPA repo, `v1/test/cases/testdata/v1`, with 148 directories. The independent Rust evaluator Regorus is checked against it.
    <https://github.com/open-policy-agent/opa/tree/main/v1/test/cases/testdata>, <https://github.com/microsoft/regorus>
- **What is missing:** No official formal (denotational or operational) semantics. Searches found no peer-reviewed Rego formalization.
  The Cedar paper (arXiv 2403.04651) says of authorization languages generally that "no prior authorization language enjoys" a sound, complete, decidable SMT encoding.
- **Points where the semantics need care:**
  - Undefined vs. false.
  - `default` rules.
  - `eval_conflict_error` when a complete rule produces two values. It is a run-time error, not a decision.
    <https://www.openpolicyagent.org/docs/errors/eval-conflict-error/complete-rules-must-not-produce-multiple-outputs>
  - A large built-in library (roughly 200 functions; count *unverified*), each defined only by prose and by its Go implementation.
- **Verdict:** A small fragment can be encoded without guessing, using the docs, the conformance cases and differential testing against OPA. The full language cannot.

### GATE-2 Expressive enough: **PASS** (high confidence, desk only)

Rego is general-purpose over JSON input, so every rule in the scenario can be written:

- **P1 (ordered classification):** a rank map.
- **P2, P5, P7, P8:** plain boolean rules, with `default allow := false`.
- **P3 (PII columns):** a set-valued rule `readable_columns contains c if …`.
- **P4 (row filters):** OPA's data-filtering feature partially evaluates a policy with `input.row` (or a table) marked *unknown*. The leftover conditions come out as SQL `WHERE`, UCAST or Lucene filters.
  This maps naturally to Lake Formation data cells filters.
  <https://www.openpolicyagent.org/docs/filtering>, <https://www.openpolicyagent.org/docs/filtering/tutorial-sql-filtering>
- **P6 (contractor deny):** Rego has **no built-in deny-overrides combinator**. Precedence is a coding convention (`allow if { …; not deny }`), and a missed `not deny` is a hole.
  The project lint must enforce the convention.
- **A0–A4:** the tool name, the user's role and `input.args.amount` are plain JSON, so `amount <= 500` is trivial. A4 ("tools added later") follows from `default allow := false`.
- **AuthZEN-shaped input:** works if the request is shaped like `{subject, action, resource, context}`.

Sketch (Rego v1). P1 with the P6 override, then A2:

```rego
rank := {"public": 0, "internal": 1, "confidential": 2}
default allow := false                                            # P8 / A4
deny if { input.principal.employment == "contractor"; input.resource.classification == "confidential" }  # P6
allow if { input.action in {"read","describe"}; input.resource.domain in input.principal.domains        # P1
           rank[input.resource.classification] <= rank[input.principal.clearance]; not deny }
refund_cap := {"sales_analyst_us": 500, "sales_analyst_eu": 500, "finance_analyst": 10000}
allow_tool if { input.resource.tool == "crm.issue_refund"; input.context.args.amount <= refund_cap[input.subject.role] }  # A2
```

### GATE-3 Analyzable fragment: **UNCERTAIN** (plausible; it would be our own design)

- **Termination:** Recursion is rejected at compile time (`rego_recursion_error`). The docs state that policy evaluation "should be known to terminate", so there is no unbounded recursion to encode.
  <https://www.openpolicyagent.org/docs/errors/rego-recursion-error/rule-name-is-recursive>
- **Hard to encode:** iteration over arbitrary input collections, comprehensions, string and regex built-ins, `walk`, `graph.reachable`, `http.send` and other non-deterministic built-ins.
  Iteration over a fixed attribute domain is solver-friendly. The scenario needs only equality, set membership over finite enums, integer and real comparison, and negation of rule references.
- **Enforcing a fragment, part 1:** A *capabilities* file restricts which built-ins a policy may use. The build fails if the policy depends on anything else. It can drop `http.send` entirely.
  <https://www.openpolicyagent.org/docs/operations>, <https://www.openpolicyagent.org/projects/regal/configuration/capabilities>
- **Enforcing a fragment, part 2:** Regal (the linter and LSP) supports custom rules written in Rego. Those rules could enforce structural restrictions, such as "only these rule shapes" or "every `allow` body ends with `not deny`".
  <https://github.com/open-policy-agent/regal>
- **Precedent for a fragment:** OPA itself defines a restricted fragment for data filtering: comparisons, `startswith`/`endswith`/`contains`, `in`, and `not` limited to simple expressions.
  It shows the project already reasons about such fragments. It is a code-generation fragment, not a verification one.
  <https://www.openpolicyagent.org/docs/filtering/fragment>
- **Existing SMT work on Rego:**
  - *VeriRego* ("SMT-based Analysis of Rego Policies", Go, said to be by vhavlena) appears in GitHub topic listings. The repo returned 404 and could not be inspected. *(unverified)*
  - A 2026 M.Sc. research artifact does Z3-based conflict detection and repair on 696 generated HIPAA/GLBA Rego policies via a "Common Policy Model". It has no license and 0 stars, and it covers a narrow Rego shape.
    <https://github.com/Hellscream999/policy-conflict-detection>
  - Nothing found is maintained or general-purpose.
- **Verdict:** A lint-enforced fragment of roughly "stratified, non-recursive Datalog over finite enums plus linear arithmetic" is very likely SMT-decidable. We would define it, encode it and validate it against OPA ourselves.

### GATE-4 Open: **PASS**

The language docs and OPA are Apache-2.0. Regorus is MIT <https://github.com/microsoft/regorus>. No proprietary service is needed.
The Styra commercial products (DAS, Enterprise OPA) are not required. Data filtering is now documented on openpolicyagent.org.
It is *(unverified)* which OPA release first shipped data filtering in OSS.

## Preliminary criterion evidence

**W1 (preliminary: 2/5).**
- Termination is guaranteed, partial evaluation exists, and the type checker accepts JSON Schemas for `input` and `data`.
  These are useful building blocks, but none of them proves properties.
  <https://www.openpolicyagent.org/docs/policy-language> (schema section)
- There is no published, maintained SMT/formal analysis, no formal semantics, and no equivalence or subsumption tool.
  Without a semantics in the literature, Rego cannot reach 4.
- Partial evaluation over symbolic `input` is a strong lever for *our own* encoder. Its residual queries over unknowns are a symbolic normal form.
  If the spike shows an encoder built on partial evaluation that is complete for the fragment, argue for 3.

**W4 (preliminary: 3).** CNCF graduated and widely deployed: Kubernetes Gatekeeper, Conftest, Envoy ext_authz. It is a de-facto standard, not one ratified by a standards body.

**W5 (preliminary: 4–5).**
- Parser, type checker, `opa test` (with coverage), `opa fmt`, Regal lint and LSP, a Wasm compiler, and a JSON AST via `opa parse`.
- **Go:** native library (`github.com/open-policy-agent/opa/v1/rego`).
- **Rust:** Regorus, which is mostly compliant but does not cover every built-in.
- **Python:** Regorus bindings, plus Wasm.
- **Kotlin/JVM:** `opa-java` (REST client) and `opa-java-wasm`, both active <https://github.com/open-policy-agent/opa-java-wasm>.
- No official Python SDK was found. Third-party clients exist.

**W8 (preliminary: 3).**
- CNCF graduated, with very active releases (about every 2–3 weeks).
- Single-employer concentration for core OPA (Apple), and Styra's commercial steward is gone.
  Longer-term risk is real, though the record over the 16 months since the acquisition shows continued releases.

**W9 (preliminary: 2).**
- AuthZEN Authorization API 1.0 became final in January 2026. <https://openid.net/authorization-api-1-0-final-specification-approved/>
- OPA core has no native AuthZEN endpoint. Support comes through a community plugin (`opa-authzen-plugin`, single eval passing interop as of 2026-04). *(secondary source)*
  <https://dev.to/kanywst/i-built-an-opa-plugin-that-turns-it-into-an-authzen-compatible-pdp-i81>
- OPA-based PDPs appear in AuthZEN interop results. <https://openid.net/authorization-interop-results/> *(not checked per scenario)*
- Rego is not CEL and has no import/export to other policy languages.

## Spike recommendation: **Shortlist: yes** (as the expressive, general-purpose comparator)

**Rationale:** Rego clears GATE-2 and GATE-4 easily, and has the richest tooling in Go. Its built-in row-filter compilation (data filtering to SQL/UCAST) fits Lake Formation data cells filters better than any rule-only language.
The weak point is W1 and GATE-3. Formal verification would rest entirely on a fragment we define ourselves and an encoder we build without a published semantics.
The spike must show that this costs weeks, not a research programme.

**Questions the spike must answer:**
1. Can P1–P8 and A0–A4 be written in a lint-enforceable fragment, enforced by a capabilities file plus custom Regal rules? List every construct that falls outside it.
2. Can the fragment be encoded to SMT (cvc5/Z3) using `opa parse` or the compiled AST? Is the result proven equivalent to OPA by differential testing on the conformance cases and on random inputs?
3. How are undefined values, `default` and `eval_conflict_error` encoded? Can the analysis prove that no conflict error occurs?
4. Can deny-overrides (P6, A3) be guaranteed structurally rather than by convention?
5. Do partial-evaluation residuals for P3 and P4 translate exactly to Lake Formation data cells filters, and to Cedar for A2?
6. Equivalence and subsumption: can two versions of the fragment policy be diffed with a counterexample (G6)?
7. Is VeriRego real and reusable? Contact the author, or locate the paper.

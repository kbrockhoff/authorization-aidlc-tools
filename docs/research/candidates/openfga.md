# Candidate: OpenFGA

Desk research for [ADR-0001](../../adr/0001-source-policy-language.md), done 2026-12-11.
Scores marked **preliminary** are proposals for the spike to confirm or revise.
Items marked *(unverified)* could not be confirmed from a primary source.

## Summary

- **What:** a Zanzibar-style relationship-based access control (ReBAC) engine. It has three parts:
  - an *authorization model* DSL: types, relations, and the operators union `or`, intersection `and`, exclusion `but not` and `X from Y`
  - *relationship tuples*, stored as data
  - *conditions*, written in CEL and attached to tuples
  <https://openfga.dev/docs/configuration-language>, <https://openfga.dev/docs/modeling/conditions>
- **Governance:** Okta/Auth0 open-sourced it in 2022. It was a CNCF Sandbox project from 2022 and moved to **Incubating on 2025-10-28**.
  <https://openfga.dev/blog/incubation-announcement>, <https://www.cncf.io/blog/2025/11/11/openfga-becomes-a-cncf-incubating-project/>
- **Maintainers:** 29 people. 26 work for Okta; the others are Grafana Labs (1), Netlight (1) and independent (1).
  This is heavy single-vendor concentration. <https://github.com/openfga/community/blob/main/MAINTAINERS.md>
- **License:** Apache-2.0 (server, language, SDKs, CLI) <https://github.com/openfga/openfga>
- **Activity:** latest releases are v1.23.1 (2026-12-10), v1.23.0 (2026-11-20) and v1.22.1 (2026-10-28). The repo has about 6.3k stars and was pushed 2026-12-11.
  <https://github.com/openfga/openfga/releases>

## Gate assessment

### GATE-1 Precise semantics: **UNCERTAIN** (leaning FAIL for a formal proof, PASS for exhaustive checking)

- **What exists:**
  - An ANTLR grammar (`OpenFGALexer.g4`/`OpenFGAParser.g4`), with Go, Java and JS parsers and validators <https://github.com/openfga/language>
  - Prose docs that track the Zanzibar paper (the docs say "the JSON syntax closely tracks the Zanzibar paper")
  - The reference server
- **What is missing:** No formal semantics document was found, and no OpenFGA-specific paper.
  The CNCF security self-assessment mentions only server-side model validation, for example rejecting "disallowed cyclical or problematic definitions".
  <https://tag-security.cncf.io/community/assessments/projects/openfga/self-assessment/>
- **Points that need care:**
  - Cycle handling in Check.
  - Wildcard `user:*` semantics.
  - What happens when a condition parameter is missing from context, which affects default-deny behavior.
  - Tuple context taking precedence over request context.
  - The CEL cost limit (default 100), above which evaluation errors.
  - These are documented in prose only. <https://openfga.dev/docs/modeling/conditions>
- **Positive:** the relational core (union, intersection, exclusion, `from`) maps cleanly onto stratified Datalog / graph reachability. Only that core could be encoded without guessing.

### GATE-2 Expressive enough: **UNCERTAIN** (leaning FAIL on row and column filters)

Every rule in the scenario can be *approximated* by turning attributes into objects and tuples, but several need encoding tricks.

- **P1 ordered classification.** A single CEL condition sees only *its own* tuple's context plus the request context.
  So "resource level ≤ principal clearance" cannot compare two stored attributes. There are two workarounds:
  - **(a)** model levels as objects with a `higher` chain, so that `cleared from classification` is satisfied by anyone cleared at a higher level;
  - **(b)** pass clearance in the request context, which trusts the caller.
- **P3 PII columns.** Columns become objects linked to their parent table.
  - `pii` is a tuple, and its *absence* means non-PII. A missing tuple therefore **fails open**, which is the opposite of the "no holes" goal.
  - Getting the set of readable columns needs ListObjects per table, not a predicate.
- **P4 row filters.** **Not expressible as a predicate.** OpenFGA returns booleans or object lists, and has no residual or filter output like OPA's partial evaluation.
  The closest approximation is per-(table, region) partition objects. That is an approximation that has to be recorded.
- **P6 contractor deny.** Written as `… but not blocked`, with `blocked: contractor from conf_flag`.
  Exclusion is native, but the deny depends on tuples (a contractor tuple and a confidential flag). A missing tuple means no deny, so it also **fails open**.
- **P5, P7, P8.** Fine. Anything with no tuple is denied.
- **A2 amount bounds.** CEL condition on the role→tool tuple, `amount <= max`. `max` comes from tuple context and `amount` from request context. <https://openfga.dev/docs/modeling/conditions>
- **A3.** `can_invoke: invoker but not destructive`, which again depends on tuples.
- **A4.** Natural: a new tool has no tuples, so it is denied.
- **A0 delegation ceiling.** Intersection: `invoker and on_behalf_user_can …`. Plausible but untested.

Sketch: P1 (via level objects) and P6, then A2.

```
type level
  relations
    define higher: [level]
    define cleared: [user] or cleared from higher         # ordered classification
type table
  relations
    define domain: [domain]
    define classification: [level]
    define conf_flag: [flag]
    define blocked: contractor from conf_flag             # P6 (flag:confidential#contractor)
    define can_read: (member from domain and cleared from classification) but not blocked   # P1, P6
condition under_cap(amount: double, max: double) { amount <= max }
type tool
  relations
    define invoker: [role#member with under_cap]          # A2: tuple context {max: 500 | 10000}
```

### GATE-3 Analyzable fragment: **UNCERTAIN**

- **Model alone:** the model without conditions is a fixed set of rules over a tuple database. Recursion through usersets and `from` is allowed (for example, nested groups).
- **"No holes" needs both:** whether a property holds depends on the **model plus the tuples**. A proof over the model alone has to quantify over *all tuple sets*.
  For recursive Datalog, general containment and equivalence questions are undecidable. This is standard database theory; it was not looked up for this note *(unverified citation)*.
  A non-recursive fragment, with no userset recursion and bounded `from` depth, would be decidable.
- **Conditions:** restricted to linear comparisons on int and double, they are SMT-friendly. General CEL (strings, macros, lists) is not fully decidable.
- **Practical level:** *exhaustive* checking over a finite tuple snapshot (G3 level 2) is straightforward, because it is graph evaluation.
  A *formal* proof over all principals and attributes needs an encoding of our own, plus lint rules that forbid recursion and keep conditions linear.
- **Tooling:** none of this exists today. The only lint is model validation in `openfga/language`.
  The only test tooling is `fga model test` with `check`, `list_objects` and `list_users` assertions in `.fga.yaml`. The docs mention no static analysis or exhaustive verification.
  <https://openfga.dev/docs/modeling/testing>
- **Comparison:** the AuthZed comparison presents Cedar as the analyzable alternative to Zanzibar-style systems. <https://authzed.com/learn/openfga-alternatives>

### GATE-4 Open: **PASS**

Apache-2.0 server, grammar and SDKs. The server is self-hostable, so no proprietary service is needed.
(Okta's hosted FGA is optional.) <https://github.com/openfga/openfga>

## Preliminary criterion evidence

**W1 (preliminary: 2/5).** Today only testing (`fga model test`) and exhaustive snapshot evaluation are practical. There is:
- no formal semantics;
- no SMT encoding;
- no equivalence or subsumption tool;
- no published analysis.

The relational core is structurally simple, close to Datalog with stratified negation, which is a point in its favor. But because attributes live in tuple *data*, "no holes" for P3 and P6 is a property of the data, not of the policy, and that undercuts G3.
A score of 1 is arguable.

**W4 (preliminary: 2–3).** CNCF incubating, not graduated. There are many production adopters, listed in `ADOPTERS.md` <https://github.com/openfga/community>.
It is not ratified by any standards body, and its Zanzibar heritage gives it de-facto ReBAC mindshare.

**W5 (preliminary: 3).**
- **Languages:**
  - Go: native server and Go SDK.
  - Python and Java SDKs exist, so Kotlin can use the Java SDK.
  - The grammar has parsers in Go, Java and JS.
  - No Rust parser or SDK was found.
  - Repos: <https://github.com/openfga/go-sdk>, <https://github.com/openfga/python-sdk>, <https://github.com/openfga/java-sdk>, <https://github.com/openfga/language>
- **Developer tooling:** CLI with model test <https://github.com/openfga/cli>, a VS Code extension *(unverified)*, and a formatter via the CLI transform *(unverified)*.
- **Embedding:** using it as an in-process Go library rather than a server is *(unverified)*.

**W8 (preliminary: 3).** CNCF incubating, with releases about every 2–4 weeks. Contributors are dominated by Okta: 26 of 29 maintainers.

**W9 (preliminary: 3).**
- The AuthZEN Authorization API 1.0 is native, but **experimental**. It needs `--experimentals=authzen`, and "the API surface may change".
  <https://openfga.dev/docs/interacting/authzen>
- The AuthZEN spec became final in January 2026. <https://openid.net/authorization-api-1-0-final-specification-approved/>
- Conditions are CEL, which helps with the Google target (CEL-based) per intent §6.
- No import or export to other policy languages was found.

## Spike recommendation: **Shortlist: no** (or a low-priority, time-boxed spike only)

**Rationale:**
- **Scenario fit:** OpenFGA is well suited to relationship graphs, but a poor fit for this scenario, as intent §6 already anticipated.
  - Row filters (P4) have no native form.
  - Column handling (P3) and ordered classification (P1) need encoding tricks.
  - Every exclusion rule (P3, P6, A3) depends on tuples being present, so missing data fails open.
- **G3 fit:** "No holes" becomes a property of model plus tuple data. Proving it means verifying the tuple-writing pipeline too, and there is no existing formal tooling to start from.
- **What it offers:** CEL conditions and native AuthZEN are real interop advantages, but W9 (5) and W2c (6) carry little weight against W1 (25).

**If spiked anyway, key questions:**
1. Can P1–P8 be encoded so that missing tuples fail *closed*? For example, require explicit `non_pii` and `employee` tuples, and intersect with them instead of excluding.
2. Can P4 be expressed in any way that translates exactly to a Lake Formation row filter, or must it be reported as an approximation?
3. Is there a lint-enforceable non-recursive fragment, with linear CEL only, that covers the scenario? Is a model-plus-tuple-schema encoding to SMT feasible?
4. Exact Check semantics for missing condition parameters, cycles and wildcards. Confirm them from server source and tests.
5. Can Cedar (AgentCore) and Lake Formation targets be generated from model plus tuples without enumerating the tuples into grants?

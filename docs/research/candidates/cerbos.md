# Candidate: Cerbos

Desk research for [ADR-0001](../../adr/0001-source-policy-language.md).
Gathered 2026-12-11. All scores are **preliminary** until the spike
(`spikes/policy-language/cerbos/`) confirms them. Items marked
**[unverified]** were not confirmed against a primary source.

## Summary

- **What:** A stateless PDP written in Go. Policies are YAML or JSON, and
  conditions are CEL. There are six policy kinds: resource, principal,
  derived roles, role policies, exported variables and exported constants.
  <https://docs.cerbos.dev/cerbos/latest/policies/>
  It has scoped (hierarchical) policies, a YAML test framework, JSON
  Schema validation of attributes, and `PlanResources`, which returns
  query plans as filter ASTs.
- **Governance:** Vendor-led by Cerbos (the company). The repo has no
  `GOVERNANCE.md` (repo root listing) and no foundation backing.
  Alex Olivier (Cerbos) chairs the OpenID AuthZEN WG
  (<https://openid.net/wg/authzen/>).
- **License:** The PDP is Apache-2.0 (`LICENSE`). Cerbos Hub is a
  commercial managed control plane, priced per monthly active principal,
  with a $0 PoC tier. It adds managed CI/CD, playgrounds, unified audit
  logs and in-browser/serverless authorization.
  <https://www.cerbos.dev/pricing> The OSS PDP needs no Hub.
- **Maturity and activity:** Created 2021-03. The latest release is
  **v0.58.0 (2026-11-23)**. Releases are roughly monthly: v0.57.0 on
  2026-10-23 and v0.56.0 on 2026-09-30. There are about 4.7k stars and
  34 contributors on the API's first page, bots included (GitHub API).
  It is still pre-1.0.

## Gate assessment

### GATE-1 Precise semantics: **PASS (marginal)**

- Conditions are CEL, which has a normative language definition
  (<https://github.com/google/cel-spec/blob/master/doc/langdef.md>) and
  guaranteed termination
  (<https://github.com/cel-expr/cel-java/tree/main/verifier>).
- Decision combining is specified only in prose
  (<https://docs.cerbos.dev/cerbos/latest/policies/evaluation>):
  - Principal policies are checked first, and an explicit decision there
    is final per action.
  - Then the resource policy is looked up by kind, version and scope.
  - Then derived roles are evaluated.
  - Role policies narrow the allowed actions.
  - Within a role, DENY overrides ALLOW. Across roles, an ALLOW from any
    role wins if that same role has no DENY.
  - The default is deny.
- The Go implementation is the reference implementation.
- **Caveats:**
  - There is no formal semantics of the combining layer. Scope
    permissions (`override_parent` versus requiring parental consent)
    are not described on the evaluation page and need reading from the
    code.
  - Cerbos adds non-standard CEL functions: hierarchy, `inIPAddrRange`,
    SPIFFE, `now`, `timeSince`
    (<https://docs.cerbos.dev/cerbos/latest/policies/conditions>).

### GATE-2 Expressive enough: **PASS (expected; spike to confirm)**

- **P1.** Ordering via an exported constants map,
  `C.rank[R.attr.classification] <= C.rank[P.attr.clearance]`.
- **P6 / A3.** Use `EFFECT_DENY` with `roles: ["*"]`. **Pitfall:** deny
  only wins *within* a role. A contractor deny scoped to one role could
  be outvoted by an ALLOW from another role the principal holds. The
  spike must show that `roles: ["*"]` closes this, and lint must require
  it for overriding denies.
- **P3 (PII columns).** Model a column as the resource kind, or use
  per-column actions. There are no obligations; `outputs` exist but are
  informational [unverified that outputs are never enforced].
- **P4 (rows).** `PlanResources` on a row kind returns `KIND_CONDITIONAL`
  with an AST such as `in(region, ["US"])`. That maps directly to a Lake
  Formation data cells filter row expression
  (<https://docs.cerbos.dev/cerbos/latest/api/>).
- **P8 / A4.** Default deny, including tools added later, holds because
  "If no policy exists for the kind … the result is `EFFECT_DENY`"
  (evaluation page).
- **A0.** The principal is the end user; the agent is in `auxData` or
  `R.attr`.
- **A2.** A numeric CEL bound.

Sketch (not compiled):

```yaml
# resource policy, resource: "table"
- actions: [read, describe]
  effect: EFFECT_ALLOW
  roles: ["*"]
  condition: {match: {all: {of: [
    {expr: R.attr.domain in P.attr.domains},
    {expr: C.rank[R.attr.classification] <= C.rank[P.attr.clearance]}]}}}   # P1
- actions: ["*"]
  effect: EFFECT_DENY
  roles: ["*"]
  condition: {match: {expr: P.attr.employment == "contractor" && R.attr.classification == "confidential"}}   # P6
# resource policy, resource: "tool:crm.issue_refund"
- actions: [invoke]
  effect: EFFECT_ALLOW
  roles: [sales_analyst_us, sales_analyst_eu]
  condition: {match: {expr: R.attr.args.amount <= 500}}   # A2; finance_analyst rule has <= 10000
```

### GATE-3 Analyzable fragment: **UNCERTAIN (leaning PASS)**

- CEL is non-Turing-complete and always terminates. The fragment the
  scenario needs is decidable in SMT (linear integer arithmetic over
  strings, enums and finite sets): attribute access, `==`, `<=`, `in` on
  finite lists, `&&`, `||`, `!`, and constant map lookup.
- Lint can enforce the subset by forbidding:
  - comprehension macros (`all`, `exists`, `map`, `filter`, which are
    listed in the conditions docs)
  - Cerbos extensions
  - `now`
  - regex
- Cerbos has `internal/inspect`, which lists the attributes and
  variables a policy uses, as a starting point. It is not a subset
  checker.
- The combining layer is finite and structural (roles × rules × scopes),
  so it can be encoded as SMT. Nobody has published one.
- Note that `PlanResources` already does partial evaluation to residual
  ASTs. That is useful for G5 translation, but it is not a proof tool.

### GATE-4 Open: **PASS**

The Apache-2.0 PDP, compiler and test runner run fully offline
(pricing page: "free forever" OSS). Hub is optional.

## Preliminary weighted evidence

- **W1 (proposed 2/5, could reach 3).**
  - Cerbos ships no formal or SMT analysis. `cerbos compile` validates
    the policies and runs test suites. The docs mention no
    unreachable-rule or conflict analysis
    (<https://docs.cerbos.dev/cerbos/latest/policies/compile>).
  - Outside Cerbos, the Google **CEL Verifier** (Aug 2026, Apache-2.0,
    Java, Z3) proves CEL satisfiability, validity and equivalence, and
    checks assume/assert invariants with counterexamples. Comprehensions
    are handled by *bounded* model checking.
    <https://github.com/cel-expr/cel-java/tree/main/verifier>,
    <https://opensource.googleblog.com/2026/08/securing-the-agentic-era-introducing-formal-verification-for-cel.html>
  - It works per expression and knows nothing of Cerbos combining.
    Cerbos runs on cel-go, and the verifier targets cel-java, so
    semantic drift is possible. Custom functions yield "Inconclusive".
  - Scores 3 if the spike shows the verifier handles scenario conditions
    and the combining layer encodes cleanly. Otherwise 2.
- **W4 (prelim 1).** Single-vendor open source, no standards body. It
  has moderate adoption (about 4.7k stars), more than SAPL.
- **W5 (prelim 3).**
  - Mature Go compiler, test runner, REPL (`cmd/cerbos/repl`), JSON
    Schemas for policy files, and Hub playground traces.
  - Client SDKs exist for Go, Java, JS, .NET, PHP, Python, Ruby and Rust
    (GitHub `cerbos` org). These are **PDP API clients**, not policy
    parsers.
  - Policy parsing and compiling is Go-only. Other languages would use
    the protobuf/JSON policy schema in `api/` and `schema/` [unverified
    completeness].
  - There is no first-party LSP or formatter [unverified].
- **W8 (prelim 2–3).** An active company with monthly releases. It
  depends on a single vendor and has no foundation.
- **W9 (prelim 4).**
  - AuthZEN 1.0 endpoints shipped in v0.48 (2025-12):
    `/.well-known/authzen-configuration`, `/access/v1/evaluation` and
    `/access/v1/evaluations`.
    <https://www.cerbos.dev/blog/cerbos-pdp-v0-48-open-id-auth-zen-support-improved-query-plans-faster-bundle-loading>
  - Conditions are CEL, which helps W2c (Google UAP).
  - No import or export to Cedar or Rego [unverified].

## Spike recommendation

**Shortlist: Yes.** Three things favour Cerbos:

- Its conditions are CEL, which aligns with the Google target, and a
  CEL SMT verifier now exists.
- `PlanResources` produces residual filter ASTs that match Lake
  Formation row filters well.
- It has the strongest AuthZEN position of any candidate.

W1 is still unproven at the policy level, and its role-scoped deny
semantics are a real hole class the verifier must model. The spike must
answer:

1. Can the cel-java verifier check the scenario's conditions, written
   in the Cerbos CEL environment, without returning Inconclusive? Are
   cel-go and cel-java semantics equivalent on that fragment?
2. Encode the combining layer (principal, then resource, derived roles,
   role policies, scopes) in SMT. Prove P6 overrides allows across
   *all* roles, and show a counterexample when `roles: ["*"]` is
   omitted.
3. Is column-level PII (P3) as resource kind or action natural to read,
   and does it translate to Lake Formation column exclusions?
4. Is `PlanResources` output a sound basis for data cells filters (G5),
   and can it be checked for equivalence?
5. Can we parse and compile policies outside Go (protobuf schema), or
   does that constrain open question #6 (implementation language)?

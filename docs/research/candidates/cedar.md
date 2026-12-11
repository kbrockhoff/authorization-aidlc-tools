# Candidate: Cedar

Desk research for ADR-0001 (beads `authztools-n1f.3`). Status as of
2026-12-11. All scores are **preliminary** until the spike
(`spikes/policy-language/cedar/`) confirms them. Items marked
**UNVERIFIED** were not confirmed against a primary source.

## Summary

| Item | Finding | Source |
|---|---|---|
| What | A policy language for permit/forbid authorization over principal/action/resource/context (PARC). Default deny, forbid wins, with a schema and a typechecker (validator) | https://arxiv.org/abs/2403.04651 |
| Governance | **CNCF Sandbox project, accepted 2025-10-08.** Not Incubating or Graduated | https://www.cncf.io/projects/cedar/ ; https://aws.amazon.com/blogs/opensource/cedar-joins-cncf-as-a-sandbox-project |
| License | Apache-2.0 for every repo checked (cedar, cedar-spec, cedar-go, cedar-java) | GitHub API, `repos/cedar-policy/*` |
| Latest releases | `cedar-policy` v4.15.0 (2026-11-16) and `cedar-policy-symcc` v0.9.1 (2026-11-25) | https://github.com/cedar-policy/cedar/releases |
| Activity | `cedar` and `cedar-spec` both pushed on 2026-12-11. cedar-spec had commits on 12-04, 12-07 and 12-09. The `cedar` repo has about 1.9k stars | GitHub API |
| Standardization | No standards-body spec. One individual IETF draft (Cedar profile for OAuth RAR, -02, Feb 2024) appears to have expired (**UNVERIFIED**). A June 2026 IETF draft treats Cedar as an opaque payload | https://datatracker.ietf.org/doc/draft-cecchetti-oauth-rar-cedar/ ; https://datatracker.ietf.org/doc/html/draft-cabanillas-nmop-authz-policy-sharing-model-03 |

## Gate assessment

### GATE-1 Precise semantics: **PASS**

- The evaluator, authorizer and validator are formalized in Lean
  (`cedar-spec/cedar-lean`). The Rust implementation is
  differentially tested against it.
  https://github.com/cedar-policy/cedar-spec ; https://arxiv.org/abs/2407.01688
- Lean proves validator soundness and the properties of
  forbid-overrides-permit and default deny.
  https://arxiv.org/abs/2403.04651 (§4, §5)

### GATE-2 Expressive enough: **PASS (with approximations; confirm in spike)**

Reasoning against the reference scenario:

| Rule | Encoding | Caveat |
|---|---|---|
| P1 | `domain` is a String. `classification` and `clearance` are encoded as `Long` ranks (0, 1, 2) so that `<=` works | Cedar has no ordered enum, so the lint must enforce the rank encoding |
| P2 | `permit … when { resource.classification == 0 }` | none |
| P3 | Model `Column` as an entity, `in` its `Table` (hierarchy), with `pii: Bool`. Add `forbid read on Column when pii && !principal.pii_access` | Columns become resources. Data-cells-filter translation has to aggregate columns per table |
| P4 | Model `Row` resources with `region` and add a `forbid` unless `principal.regions.contains("ALL") \|\| principal.regions.contains(resource.region)` | No native row-filter construct. A row filter is the **residual** of partial evaluation on an unknown `resource.region` (`tpe` feature, experimental). https://docs.rs/crate/cedar-policy-core/4.11.0/source/src/lib.rs |
| P5, P7, P8 | Plain permit with conditions. P7 is implied by default deny; an explicit `forbid` adds defense in depth | none |
| P6 | `forbid` overrides every permit | Native |
| A0 | The principal is the end user: `AgentCore::OAuthUser` with JWT claims as tags. The agent is the gateway caller | The A0 "and the user satisfies the rule" condition becomes a conjunct on user tags. On AgentCore every tag is a String (`docs/research/agentcore-policy.md` §3.1), so the role and region claims need `like` or `==` |
| A2 | `context.input.amount <= 500`. AgentCore maps a JSON `number` to `decimal`, so the AgentCore form is `.lessThanOrEqual(decimal("500"))` | none |
| A3 | Put destructive tools in an action group (`action in Action::"Destructive"`) and `forbid` it | Cedar has no tool-annotation attribute. Group membership comes from the gateway schema and translator (**spike**) |
| A4 | Native default deny. A tool added later matches no `permit` | AgentCore requires every policy's actions to exist in a gateway schema (agentcore-policy.md §4 item 10) |

Sketch:

```cedar
permit(principal, action in [Action::"read", Action::"describe"], resource is Table)
  when { principal.domains.contains(resource.domain) &&
         resource.classification <= principal.clearance };            // P1
forbid(principal, action, resource)
  when { principal.employment == "contractor" && resource.classification == 2 }; // P6
permit(principal, action == Action::"crm___issue_refund", resource)
  when { (principal.role == "finance_analyst" && context.input.amount <= 10000) ||
         (["sales_analyst_us","sales_analyst_eu"].contains(principal.role) && context.input.amount <= 500) }; // A2
```

P6 on a `Column` or `Row` needs the classification inherited from its
table. Cedar cannot read attributes through `in`, so the
classification has to be copied onto the column or row entity, or P6
written per entity type (**spike**).

### GATE-3 Analyzable fragment: **PASS**

- The **Cedar Symbolic Compiler (SymCC)** compiles *validated*
  policies to SMT-LIB and checks them with cvc5. It offers
  `check_never_errors`, `check_always_allows`/`denies`, `check_implies`
  (subsumption), `check_equivalent` and `check_disjoint`, each with a
  `_with_counterexample` variant that returns a concrete request and
  entity store. https://docs.rs/cedar-policy-symcc
- In Lean, the compiler is **proved sound and complete** with respect
  to the concrete semantics (`compile_is_sound` and its completeness
  counterpart).
  https://github.com/cedar-policy/cedar-spec/blob/main/cedar-lean/Cedar/Thm/SymbolicCompilation.lean ;
  SymCert paper: https://cdn.amazon.science/9f/c9/5d18658a41c48628b686493aa327/scipub-approval152134-46496997-symcert-verifying-smtbased-policy-analyses.pdf
- **Feature coverage, read from the Lean source:** `like` (`string.like`),
  `hasTag`/`getTag` (`compileHasTag`/`compileGetTag`), and the
  `decimal`, `ipaddr`, `datetime` and `duration` comparisons are all
  encoded. Empty set literals are rejected (`unsupportedError`).
  https://github.com/cedar-policy/cedar-spec/blob/main/cedar-lean/Cedar/SymCC/Compiler.lean ;
  https://github.com/cedar-policy/cedar-spec/blob/main/cedar-lean/Cedar/SymCC/ExtFun.lean
- **The fragment is "policies that pass strict validation against a
  schema."** Lint enforces it by running the Cedar validator.
- **Caveats:**
  - The Rust symcc crate is 0.x, and the CLI docs call it experimental.
    https://docs.rs/cedar-policy-cli/latest/src/cedar_policy_cli/lib.rs.html
  - It depends on an external cvc5 1.3.1 binary.
  - It analyzes Cedar only, so AgentCore's Dogwood extensions
    (guardrails, temporal) are outside the fragment.
  - String constraints on tag values (`like` on JSON text) may stress
    the solver (**spike**).

### GATE-4 Open: **PASS**

The spec (Lean), the Rust, Go and Java implementations, and SymCC are
all Apache-2.0. No service is needed: Amazon Verified Permissions is
optional. GitHub API; https://github.com/cedar-policy

## Preliminary weighted evidence

- **W1 = 5 (proposed).**
  - A published (SymCert), maintained (releases in Nov 2026) SMT
    analysis exists. It proves equivalence and subsumption and returns
    counterexamples.
  - The Lean proof covers soundness and completeness.
  - It covers the scenario's constructs (Long and decimal comparison,
    sets, tags, `like`, hierarchy).
  - Risks that would lower it to 4:
    - Row filters (P4) need TPE residuals, which SymCC does not analyze
      directly.
    - The Rust API is 0.x.
- **W4: about 2.** Not ratified. CNCF *Sandbox*, not graduated. It is
  deployed natively by AWS (Verified Permissions, AgentCore Policy) and
  by NVIDIA OpenShell
  (https://docs.nvidia.com/openshell/how-it-works/policies/cedar).
  That is more than "single-vendor OSS", but below the anchor for 3.
- **W5: about 4.**
  - **Rust**, native: CLI, formatter, `cedar-language-server`, WASM
    and symcc crates are all in the repo.
  - **Go**: `cedar-go` v1.9.4 (2026-11-23) has the authorizer and
    datetime, but its validator is experimental only and it has **no
    partial evaluation or templates**. https://github.com/cedar-policy/cedar-go
  - **Java/Kotlin**: `cedar-java` v4.11.0 (2026-10-29) binds to Rust
    through JNI (**UNVERIFIED** binding mechanism).
  - **Python**: third-party `cedarpy` v4.12.2 (k9securityio), Rust
    bindings. https://github.com/k9securityio/cedar-py
  - SymCC is available only from Rust or Lean, which pushes the
    verifier toward Rust (intent open question #6).
- **W8: about 4.** Under CNCF neutral governance, with very active
  releases. Most maintainers appear to be AWS employees (**UNVERIFIED**
  count).
- **W9: about 3.**
  - PARC maps almost 1:1 to AuthZEN subject/action/resource/context.
    AWS publishes an AuthZEN-to-Verified-Permissions sample.
    https://aws.amazon.com/blogs/security/how-to-support-openid-authzen-requests-with-amazon-verified-permissions
  - No CEL relationship, so the Google target needs a full translator.
  - Cedar-to-other-language converters: none found.

## Spike recommendation: **Shortlist: YES**

Cedar is the only candidate so far that meets the W1 = 5 anchor with
tooling that exists today. It is also native to AgentCore, so W2b
needs close to an identity transform.

Questions the spike must answer:

1. Can P3 (column) and P4 (row) be modeled so that SymCC proves
   invariants such as "no PII column is readable without
   `pii_access`"? Can P4 be extracted as a TPE residual and turned
   into an LF data cells filter row expression?
2. What is the cleanest ordered-classification encoding (Long ranks
   or an entity hierarchy), and can lint enforce it?
3. Can one source policy set produce both the "rich" Cedar (typed
   attributes) and the AgentCore-restricted Cedar (string tags,
   `decimal`, `AgentCore::` namespace)? Can SymCC prove
   `implies(agentcore_out, source)` (G5)?
4. How do A3 tool annotations get into action groups, and does
   "tools added later" stay denied when the schema changes?
5. What are SymCC run times on the full scenario with cvc5, and how
   stable is the 0.x API?
6. Which implementation language follows from this, given that SymCC
   is only usable from Rust or Lean?

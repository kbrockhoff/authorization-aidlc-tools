# Intent: Verifiable Fine-Grained Authorization as Code

**Status:** Draft
**Date:** 2026-12-11
**Owner:** Kevin Brockhoff

## 1. Problem

Fine-grained authorization (FGA) for data platforms and AI agents is
usually defined directly in each platform's native, proprietary mechanism:
Lake Formation grants and LF-Tags, IAM policies, database GRANTs, warehouse
row-access policies, and now per-tool rules on MCP gateways for agents.
This causes recurring problems:

- **No single source of truth.** The intended policy ("analysts in the EU
  may read non-PII columns of EU customer data") lives in tickets, wikis, and
  people's heads. What is deployed is a scattered set of grants that nobody can
  read as a whole.
- **Access holes go unnoticed.** Overlapping grants, overly broad
  wildcards, default settings that bypass fine-grained controls (for example
  `IAMAllowedPrincipals` in Lake Formation), and IAM permissions that reach
  the underlying S3 data directly all grant access that no one intended.
  These gaps are usually found during an audit or an incident.
- **No review or test discipline.** Authorization changes are made in a
  console or by ad hoc scripts. They are not linted, unit-tested, or diffed
  semantically ("who gains or loses access?") before deployment.
- **Lock-in.** Policy written for one platform cannot be reused on another,
  so every new data store means writing the policy again.

AI coding agents make this worse as well as better. They can generate
authorization configuration quickly, but without a formal definition and a
verifier, nothing checks that what they generate is correct.

## 2. Vision

Authorization is **defined once** in an industry-standard, vendor-neutral
policy language. Tooling then:

1. **Lints** the definition for style, structure, and known anti-patterns.
2. **Verifies** it is correct and complete, and proves that no principal can
   reach any resource or action the policy does not explicitly allow.
3. **Translates** it into platform-specific configuration. There are three
   initial targets:
   - **Data plane:** AWS Lake Formation (LF-Tags, LF-Tag expressions/ABAC
     grants, data cells filters) and the IAM roles that act as principals.
   - **Agent plane:** Amazon Bedrock AgentCore Policy (Cedar policies in
     a policy engine), enforced on AgentCore Gateway (MCP gateway) tool
     calls.
   - **Agent plane, non-AWS:** Google Cloud Gemini Enterprise Agent
     Platform. This means IAM Unified Access Policies (UAPs) with CEL
     conditions, enforced by Agent Gateway on agent-to-MCP-tool traffic,
     plus the gateway's authorization policies.

   The non-AWS target is there on purpose. It shows that the source policy
   and IR are not just Cedar or AWS concepts in disguise, and that the
   same agent tool policy produces the same decisions on two clouds.

   One policy can then govern both what data a person or workload can
   query and which tools, with which parameters, an AI agent may call on
   that person's behalf.
4. **Checks equivalence and drift.** It confirms that the generated (and
   deployed) configuration grants exactly what the source policy allows,
   with nothing extra.

Humans and AI agents both use the same workflow: write the policy, run the
checks, review a human-readable access diff, then apply.

## 3. Users

| Persona | Need |
|---|---|
| Data platform engineer | Generate and deploy Lake Formation and IAM config from policy, without hand-written grants |
| Agent platform engineer | Generate and deploy agent tool-access policy (AgentCore Policy on AWS, Agent Gateway IAM policies on Google Cloud) from the same source policy |
| Security / governance reviewer | Read the policy, see an access diff for each change, trust that there are no holes |
| Data owner / steward | Classify data (tags) and state who may access it in business terms |
| Auditor | Receive a generated, tamper-evident audit report showing, at a point in time, who can access what and why, with proofs (not just test results) that there are no access holes, traced back to source policy |
| AI coding agent | Make policy edits, then use lint/verify output as tight feedback before proposing a change |

## 4. Goals

- **G1 – Standard source format.** Policies are written in an
  industry-standard ABAC language, so they outlive any single tool or platform.
- **G2 – Lint.** Fast, deterministic checks with clear, located
  diagnostics. Usable in editors, pre-commit hooks, and CI.
- **G3 – Verify, with no access holes.** **Formal verification is the
  preferred method.** Properties should be *proven* by a solver or
  decision procedure (for example SMT over a decidable policy fragment),
  not just checked against sample requests. Order of preference:
  1. **Formal proof:** the property holds for *all* principals,
     resources, actions and attribute values in the modeled domain.
  2. **Exhaustive enumeration:** the property holds for every
     combination in a finite, explicit snapshot (for example the current
     catalog and principal set). It is acceptable only where the domain
     really is finite, and the report must say so.
  3. **Testing** against expected-decision suites. This is required as a
     regression and integration check, but it is **never sufficient on
     its own** to claim "no holes".

  Every finding carries a **concrete counterexample**: a request that is
  wrongly allowed or denied, which a human or agent can reproduce. The
  verifier reports, at minimum:
  - unreachable and redundant rules, and allow/deny conflicts
  - resources with no governing policy (gaps in coverage)
  - access granted by wildcards or attribute values the author did not expect
  - violations of declared invariants, such as "PII columns are never readable
    by role X" or "no principal outside the org can read prod"
  - privilege escalation paths, such as grant-with-grant-option chains or
    the ability to change tags or policy
- **G3b – Generated audit report.** Each verification run produces an
  audit report as evidence an auditor can accept without re-running the
  tool or trusting its authors. It contains:
  - **What was verified:** content hashes of the source policy, the IR,
    and each generated target plan; tool and solver versions; and a
    timestamp. Optionally the report is signed and stored as a CI
    artifact.
  - **Each property and its result:** proved, refuted (with
    counterexample), or unknown/timeout. Unknown is reported as a
    failure, never as a pass.
  - **The assurance level reached for each property** (proof,
    exhaustive, or tested), plus the modeling **assumptions and trust
    base** relied on: the platform semantics model, finite-domain
    bounds, and anything outside the model, such as network paths and
    probabilistic controls.
  - **Target equivalence results** (G5): for each target, proof or
    exhaustive check that its effective permissions are a subset of
    the source policy, and a list of every rule that could not be
    translated.
  - **Traceability:** every generated grant, tag, Cedar policy and UAP
    rule links to the source rule that caused it. Every source rule
    links to the targets that enforce it.
  - **An effective-access summary:** who can do what on which
    resources or tools, and why, in a human-readable form suitable for
    access reviews. The same content is also emitted as machine-readable
    JSON (plus SARIF for findings).

  Where possible, proof artifacts (solver certificates or proof logs)
  are kept so that a proof can be checked independently.
- **G4 – Translate to AWS Lake Formation and IAM.** Generate:
  - LF-Tag keys/values and tag assignments for databases, tables, and columns
  - LF-Tag expression grants (and principal-attribute ABAC grants where
    Lake Formation supports them) to IAM roles
  - data cells filters for row-level conditions and column-level conditions
    that cannot be expressed with tags
  - IAM roles and trust/permission policies that are scoped so they **cannot
    bypass** Lake Formation (no direct S3 data access to registered locations,
    and only the minimum `lakeformation:GetDataAccess` / Glue permissions)
  - output as IaC (Terraform and/or CloudFormation/CDK) **and** as a
    plain JSON plan, for review and testing
- **G4b – Translate to Amazon Bedrock AgentCore Policy and Gateway.**
  Generate:
  - a policy engine and its Cedar policies. Principals are
    `AgentCore::OAuthUser` (with JWT-claim tags) or `AgentCore::IamEntity`.
    Actions are gateway tools (`<Target>___<tool>`). Resources are
    gateways. Conditions apply to tool input parameters (`context.input.*`)
  - the engine's attachment to gateways, including the enforcement mode
    (`LOG_ONLY` vs `ENFORCE`) and a controlled path for promoting from
    one to the other
  - validation of the generated policies against the schema the policy
    engine derives from the gateway's tool definitions, so a renamed or
    removed tool breaks the build rather than silently disabling a rule
  - the same plain-JSON plan and IaC output as G4
- **G4c – Translate to Google Cloud Gemini Enterprise Agent Platform.**
  Generate:
  - IAM Unified Access Policies with ALLOW/DENY rules granting
    `egressViaIAP` to Agent Identity principals (SPIFFE-based
    `principal://agents.global.…` IDs). Each rule has CEL conditions on
    the MCP server, method, tool name, and tool annotations (for example
    `read_only_hint`, `destructive_hint`)
  - policy bindings to the project or to a specific Agent Gateway
  - Agent Gateway authorization policies (`REQUEST_AUTHZ`) where the rule
    needs MCP method or tool parameter matching that UAP conditions
    cannot express
  - a rollout path from `DRY_RUN` to `ENFORCED`
  - registration of in-scope MCP servers in Agent Registry, so rules can
    refer to them by registered name instead of host or path
  - the same plain-JSON plan and IaC output as G4
- **G5 – Translation is sound.** For every generated artifact, the tool
  proves (preferred) or exhaustively checks that the effective permissions are a
  **subset** of what the source policy allows (soundness). It also reports
  any allowed access that could not be expressed on the target
  (completeness gaps). It never fails open.
- **G6 – Access diff.** For any change, show who gains or loses which
  actions on which resources, in human-readable form.
- **G7 – Drift detection.** Read the live Lake Formation, IAM, AgentCore
  Policy/Gateway, and Google Cloud UAP / Agent Gateway state and report differences from the generated configuration,
  including grants made outside the tool.
- **G8 – Pluggable targets.** The translator architecture lets more
  targets be added later (for example Redshift, Snowflake, Databricks Unity
  Catalog, OpenSearch, or application PDPs via AuthZEN) without changing
  the source policy.

## 5. Non-Goals (MVP)

- A runtime policy decision point (PDP) or enforcement point. The platform
  enforces; we compile to it.
- Identity lifecycle (creating users, IdP federation, SCIM). We take
  principals and their attributes as input.
- Automatic data classification or PII discovery. Tag values are inputs,
  though we may import them from Macie or Glue classifiers later.
- A GUI policy editor. CLI, files, and CI come first.
- Targets other than Lake Formation/IAM, AgentCore Policy/Gateway, and
  Gemini Enterprise Agent Platform (Agent Gateway / IAM UAPs).
- Model-evaluated controls as a *verified* target. Google's Semantic
  Governance policies (natural-language constraints judged by an LLM)
  and Model Armor are probabilistic. We may generate them as extra
  defense in depth, but they never count toward the soundness or
  no-holes guarantees.
- Authoring policy in natural language. AgentCore's own NL-to-Cedar
  feature can be used upstream, but the reviewed source of truth is the
  policy file.
- AgentCore-specific extensions beyond Cedar (Dogwood `guardrails` /
  `temporal` blocks) in the MVP.

## 6. Source Policy Language

**The choice is open and will be decided by ADR-0001 (see
`docs/adr/`).** Adding AgentCore as a target changes the trade-off:
AgentCore Policy *is* Cedar. If Cedar is the source language, that target
becomes close to an identity transform plus scoping. If XACML/ALFA is the
source, it needs a second full translator. The Google target pulls the
other way. Its conditions are CEL, so no source language compiles to it
as a near-identity; it tests whether the IR is really neutral. Languages
that already use CEL for conditions (Cerbos, OpenFGA) should be scored
on that. The previous default is kept below for comparison.

**Previous default: OASIS XACML 3.0 as the canonical model, authored in
ALFA (Abbreviated Language for Authorization) syntax.**

Reasons:
- XACML is the established, ratified standard for ABAC, with
  subject/resource/action/environment attributes, combining algorithms,
  and obligations.
- ALFA is far easier to read and write than XACML XML, and it maps 1:1 to
  XACML.
- Defined semantics make formal analysis possible.

Alternatives to decide on (see Open Questions):
- **Cedar.** Strong formal verification story (SMT-based analysis),
  AWS-aligned, and its syntax is easy to work with. However, it is not ratified
  by a standards body.
- **OpenID AuthZEN.** A standard for the PDP *API* (request/response), not a
  policy language. Useful later for runtime interop and as a test-request
  format, but not as the source format.
- **Zanzibar-style ReBAC (OpenFGA).** Good for relationship models, but a
  poor match for tag-based data lake governance.

The tool uses an **internal intermediate representation (IR)** so that the
choice of source language is a front-end decision. Verification and
translation run on the IR.

## 7. Key Concepts and Mapping to the Initial Targets

### 7a. AWS Lake Formation and IAM

| Source policy concept | Lake Formation / IAM realization |
|---|---|
| Resource attribute (e.g. `classification`, `domain`, `region`) | LF-Tag key and allowed values, assigned to database/table/column |
| Subject attribute / role | IAM role (principal); IAM principal tags where ABAC grants are used |
| Action (`read`, `describe`, `write`, `alter`, `drop`) | LF permissions (`SELECT`, `DESCRIBE`, `INSERT`, `DELETE`, `ALTER`, `DROP`, …) |
| Permit rule over attribute conjunction/disjunction | LF-Tag expression grant (AND across keys, OR within a key's values) |
| Row/column predicate | Data cells filter |
| Deny / exception | No native deny in LF. Compile by **narrowing** grants (tag refinement or filters). If narrowing cannot be expressed exactly, **fail compilation** |
| Administrative policy (who can grant, tag, or change policy) | LF data lake admins, `GRANTABLE` options, LF-Tag permissions, IAM policy on `lakeformation:*` / `glue:*` |

### 7b. Amazon Bedrock AgentCore Policy and Gateway

| Source policy concept | AgentCore realization |
|---|---|
| Subject attribute / role | `AgentCore::OAuthUser` with JWT-claim tags (`principal.getTag("role")`), or `AgentCore::IamEntity` (IAM ARN) |
| Action | Gateway tool, `AgentCore::Action::"<Target>___<tool>"` |
| Resource | `AgentCore::Gateway::"<gateway ARN>"`. The data the tool reaches is out of the gateway's view, so it must be governed by the matching data-plane policy (7a) |
| Condition on request data | `when { context.input.<param> … }` on tool input parameters |
| Permit / deny | Cedar `permit` / `forbid`. Default deny, and forbid overrides permit. This matches the source semantics natively, unlike LF |
| Rollout safety | Engine attachment `mode`: `LOG_ONLY` first, then `ENFORCE` |
| Administrative policy | IAM on `bedrock-agentcore-control` policy, policy-engine, and gateway APIs |

### 7c. Google Cloud Gemini Enterprise Agent Platform (Agent Gateway)

| Source policy concept | Agent Gateway realization |
|---|---|
| Subject attribute / role | Agent Identity principal (`principal://agents.global.org-…/resources/…`). End users only through delegated (3LO) identity brokered by the Agent Identity auth manager. Role-like grouping must be expanded into explicit principal sets |
| Action | `egressViaIAP` permission, refined in CEL by `destination.agent_registry.mcp_server.method` and `.tool.name` |
| Resource | Registered MCP server / tool / agent / endpoint in Agent Registry (`destination.agent_registry.*`); unregistered destinations matched on host/path/method |
| Condition on tool metadata | `tool.annotations.read_only_hint`, `destructive_hint`, `idempotent_hint`, `open_world_hint` |
| Condition on tool input parameters | **Not available in UAP CEL.** Use an Agent Gateway authz policy with an MCP `params` match, or a custom `REQUEST_AUTHZ` / `CONTENT_AUTHZ` extension. If neither can express it exactly, compilation fails |
| Permit / deny | UAP ALLOW / DENY rules. Default deny, and deny overrides allow. This matches the source semantics natively |
| Outer boundary | Principal Access Boundary on the agent identity |
| Rollout safety | `iamEnforcementMode: DRY_RUN` → `ENFORCED` |
| Administrative policy | `roles/iam.accessPolicyAdmin`, `networkservices.agentGateways.use`, and Agent Registry write access |

## 8. Hole Classes the Verifier Must Catch

At minimum, beyond the logic checks on the source policy.

### 8a. Lake Formation / IAM


1. `IAMAllowedPrincipals` / "Use only IAM access control" defaults still
   active on databases or tables in scope.
2. Hybrid access mode exposing a resource to IAM-only access.
3. IAM roles with S3 read/write on registered data locations, which
   bypasses LF.
4. `ALL` / `SUPER` grants, or grantable permissions not justified by policy.
5. Resources or columns that have **no** LF-Tag. These may fall outside
   expression grants, or may be caught by broad, catalog-level grants.
6. Tag inheritance surprises: a column inherits a table tag that grants more
   than intended.
7. Cross-account grants or RAM shares not declared in policy.
8. Principals able to change tag assignments or LF-Tag values, and so
   escalate their own access.
9. Grants that exist in the account but not in the generated plan (drift).

### 8b. AgentCore Policy / Gateway

1. Gateways in scope with **no policy engine attached**, or still in
   `LOG_ONLY` mode when the policy says they should be enforced.
2. Permits with an unconstrained `action` or `resource`. These
   automatically cover tools added to a target, or gateways attached to
   the same engine, later.
3. Policies whose `when` conditions are always true (always-allow) or
   unsatisfiable (dead rules). Cross-check our verifier's results against
   the analysis AgentCore Policy provides itself.
4. Principal tags drawn from JWT claims the end user or an untrusted IdP
   can influence.
5. Tools reachable **without going through the gateway**. Examples: the
   agent's role can invoke the target Lambda directly, or the MCP server
   or API is reachable on the network.
6. Outbound credentials (OAuth scopes or IAM role) for a gateway target
   that grant far more than any permitted tool call needs.
7. Agent-to-data escalation: a permitted tool queries Lake Formation
   data as a service role broader than the calling principal's own data
   access (a confused deputy between the two targets).
8. Policies or engines changed outside the tool (drift), including
   policies created with NL authoring in the console.

### 8c. Gemini Enterprise Agent Platform / Agent Gateway

1. Agents deployed **without an Agent Identity**, or reaching MCP servers
   **without going through Agent Gateway**. This includes egress paths
   that skip the gateway, and service-account credentials used
   alongside the agent identity.
2. Bindings left at `DRY_RUN` where the policy says they should be
   enforced, or authz extensions configured to fail open.
3. UAP allow rules that match on unregistered host/path patterns
   (`startsWith`, `contains`) and so cover more destinations than
   intended.
4. Allow rules on an MCP server with no `tool.name` or `method`
   condition, which automatically cover tools added to that server later.
5. Reliance on tool annotations (`read_only_hint`) that the MCP server
   declares about itself and could misstate. Flag any rule whose safety
   depends on an annotation.
6. Stale bindings: Agent Identity is tied to the hosting resource, so
   deleting or redeploying an agent leaves orphaned principals in bindings.
7. Delegated (3LO) end-user tokens with scopes wider than the permitted
   tool calls need.
8. The `iam.managed.disableAccessPolicyBindings` constraint, or org-level
   bindings, overriding or shadowing the generated project/gateway
   bindings.
9. Drift: policies, bindings, or Agent Registry entries changed outside
   the tool.

## 9. Workflow

```
policy/*.alfa ──► lint ──► compile to IR ──► verify (invariants, holes)
                                               │
                                               ▼
                                 translate ──► lakeformation plan (JSON)
                                               │        └─► IaC (Terraform/CFN)
                                               ├─► agentcore plan (Cedar + JSON)
                                               │        └─► IaC (Terraform/CFN)
                                               ├─► gcp agent-gateway plan (UAP + authz policy JSON)
                                               │        └─► IaC (Terraform / gcloud)
                                               ▼
                      equivalence check (plan vs policy) ──► access diff
                                               │
                                               ▼
                                apply (via IaC) ──► drift check (live vs plan)
```

Every stage is a CLI subcommand. It exits non-zero on error and emits
machine-readable output (SARIF for lint/verify findings, JSON for plans
and diffs), so CI systems and AI agents can act on the results.

## 10. Success Criteria (MVP)

- A reference policy covering at least 3 data domains, 3 classification
  levels, column-level PII, and one row-level filter compiles to a Lake
  Formation and IAM configuration that deploys cleanly to a test account.
- The same reference policy, extended with an agent that calls at least 3
  MCP tools (one with a parameter-bounded permit and one forbidden for a
  role), compiles to an AgentCore policy engine. When attached to a test
  gateway in `ENFORCE` mode, that engine allows and denies exactly the
  calls in an expected-decisions test suite.
- The same agent policy compiles to Google Cloud UAPs and Agent Gateway
  authz policies. Bound to a test Agent Gateway in `ENFORCED` mode, it
  produces **the same decisions** as the AgentCore deployment on the
  same expected-decisions suite. Any test case that can't be expressed
  on one target is reported as an error at compile time, not found by
  a test failure.
- The no-holes invariants and translation soundness for the reference
  policy are **formally proven** for all three targets. Any property that
  only reaches exhaustive or tested assurance is listed in the audit
  report with a reason.
- Each verification run produces the G3b audit report: a readable
  report plus JSON, with input hashes, the result and assurance level
  for each property, counterexamples, assumptions, and traceability
  from source rules to target rules. An independent reviewer can
  understand it without running the tool.
- The verifier detects every seeded defect in a test corpus that covers
  all of the hole classes in §8a, §8b and §8c, plus logic conflicts and coverage gaps,
  with zero false negatives on that corpus.
- Equivalence check: for the reference policy, the effective access matrix
  (principal × resource × action, computed from the live account) matches
  the matrix the source policy allows exactly.
- Constructs that cannot be translated produce a clear error. They are
  never silently dropped and never widened.
- Lint plus verify on the reference policy runs in under 10 seconds locally.
- An AI agent given only the CLI and its diagnostics can fix a seeded
  policy defect without human help.

## 11. Constraints and Assumptions

- Lake Formation limits apply: number of LF-Tags per resource, values per
  tag, expression complexity, and data cells filter capabilities. The
  translator must know these limits and reject output that exceeds them.
- Principals are IAM roles (federated via IAM Identity Center or an
  external IdP). IAM users are out of scope.
- Glue Data Catalog is the metastore. Resources are known at compile time
  from a catalog snapshot or IaC inventory.
- AgentCore Gateway is the only path agents use to reach tools in scope.
  Gateway tool definitions are available at compile time, from IaC or by
  reading the live gateway, so policies can be checked against the
  engine's generated schema.
- AgentCore Policy constraints apply: engine and policy names must match
  `[A-Za-z][A-Za-z0-9_]*` and be at most 48 characters, and the
  `<Target>___<tool>` action naming is fixed. The feature's GA/preview
  status and regional availability must be confirmed.
- Google Cloud: agents run on a service that supports Agent Identity
  (Agent Runtime, Gemini Enterprise, Cloud Run, GKE), and every in-scope
  tool call goes through Agent Gateway. Much of this stack is Preview:
  UAPs (GA only when they contain nothing but `egressViaIAP`), Semantic
  Governance, and Agent Gateway for GKE and Cloud Run. The UAP API is
  `v3beta`, and the docs are inconsistent about the exact permission
  string and principal format. The translator pins to tested API
  versions.
- The tool never needs write credentials. Apply goes through the user's
  existing IaC pipeline. Drift checks need read-only credentials.

## 12. Risks

| Risk | Mitigation |
|---|---|
| The source language is more expressive than LF (deny, arbitrary conditions, environment attributes) | Define a supported-subset profile per target. Lint warns when a construct falls outside it, and compilation fails instead of approximating |
| Formal verification of a fully expressive language is intractable or undecidable in general | Make "analyzable" a top-weighted criterion in choosing the language. Restrict policies to a decidable profile (finite attribute domains, no unbounded functions), with lint rejecting constructs outside it. Fall back to exhaustive enumeration only where the domain is finite, and record the lower assurance level in the audit report |
| Platform semantics models (LF, AgentCore, Agent Gateway) are themselves unverified assumptions | Name them as part of the trust base in every audit report. Check each one against the live platform with differential tests in CI |
| LF semantics are under-documented (inheritance, precedence of named vs tag grants) | Build an LF semantics model backed by integration tests against a real account. Treat any mismatch as a bug |
| The choice of standard proves wrong | IR decouples front end from verifier and translators |
| AgentCore Policy is new and its semantics or APIs may still change | Pin to documented behavior. Add integration tests that run against a real gateway in CI. Keep that translator isolated behind the target interface |
| Google's UAP CEL can't see tool input parameters, so parameter-bounded rules need authz policies or a custom extension | Compile parameter conditions to the narrowest exact mechanism. Otherwise fail, and report the gap per rule. Consider shipping our own `REQUEST_AUTHZ` extension PDP (see open question #8) |
| The targets model principals differently (IAM roles, JWT claims, SPIFFE agent identities) | A principal-mapping layer in the IR, verified so a person's agent never exceeds that person's data access |

## 13. Open Questions

1. **Source language:** XACML/ALFA (standards-ratified), Cedar (native
   to AgentCore Policy, with strong formal analysis), another standard
   (NGAC, ODRL), or a widely adopted open-source language that isn't a
   formal standard (OPA/Rego, OpenFGA, SAPL, Cerbos)? Should more than
   one be supported as front ends to the IR? This is decided in ADR-0001.
2. **IaC output:** Terraform, CloudFormation/CDK, or both for the MVP?
3. **Lake Formation ABAC scope:** Use only LF-Tag expression grants to
   roles, or also principal-attribute (IAM tag) based grants? This depends
   on regional and feature availability.
4. **Verification engine:** Formal proof is preferred (G3). Which SMT
   solver(s) (e.g. Z3, cvc5) and encoding of the IR? Should we require
   proof certificates or a second solver for cross-checking? Where, if
   anywhere, is exhaustive enumeration accepted as a fallback?
5. **Invariants:** Declared in the same language (as test policies), or in
   a separate assertion format (e.g. YAML access tests: "role X can/cannot
   do Y on Z")?
6. **Implementation language** for the toolchain (Go, Rust, Python,
   Kotlin)?
7. **Agent principal model:** Does an agent act as the end user (OAuth
   token propagation, with claims as principal tags) or as its own
   workload identity (IAM)? How is "an agent's access is at most the
   user's access" checked across targets? Google ties agent identity to
   the hosting resource, with end-user access only through 3LO
   delegation. AWS supports both OAuth-user and IAM principals.
8. **Google parameter-level rules:** Compile them to Agent Gateway authz
   policies (MCP `params` match), or ship a custom `REQUEST_AUTHZ`
   extension that evaluates the IR/source policy directly? The second
   makes us run a policy decision point, which §5 currently rules out.
9. **Audit report format:** Which standards or frameworks should it map
   to (for example SOC 2 CC6, ISO 27001 A.5.15/A.8.3, NIST 800-53 AC)?
   Should it be signed (for example with Sigstore/in-toto attestations)?
   Is it HTML/PDF for humans plus JSON for machines?

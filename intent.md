# Intent: Verifiable Fine-Grained Authorization as Code

**Status:** Draft
**Date:** 2026-12-11 (revised 2026-12-12: Dogwood temporal profile, ReBAC, Ory Keto target)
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
   - **Application plane (ReBAC):** Ory Keto, a Zanzibar-style
     relationship engine. Output is OPL namespaces plus relation tuples,
     for applications that ask Keto "can subject S do P on object O?".

   The non-AWS target is there on purpose. It shows that the source policy
   and IR are not just Cedar or AWS concepts in disguise. It also shows
   that targets of very different expressiveness are handled honestly:
   Google's gateway can't condition on the end user or on tool
   arguments, so the tool must report exactly which rules it can't
   enforce there, instead of approximating them.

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
| Application platform engineer | Generate Ory Keto namespaces (OPL) and relationship tuples from the same source policy, and know which rules Keto cannot enforce |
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
    `iap.googleapis.com/resources.egressViaIAP` to Agent Identity
    principals (`principal://…` or `principalSet://…`, with
    `excludedPrincipals`). Each rule has CEL conditions on the MCP server,
    method, tool name, and tool annotations (for example
    `read_only_hint`, `destructive_hint`)
  - policy bindings to the project or to a specific Agent Gateway, split
    as needed to stay within UAP limits
  - Agent Gateway authorization policies (`mcp` method and tool-name
    matching) only where they add precision UAPs lack
  - a per-rule **untranslatable report** for conditions this target can't
    enforce at the gateway: end-user attributes, and tool-argument
    values
  - a rollout path from `DRY_RUN` to `ENFORCED`
  - registration of in-scope MCP servers in Agent Registry, so rules can
    refer to them by registered name instead of host or path
  - the same plain-JSON plan and IaC output as G4
- **G4d – Translate to Ory Keto.** Generate:
  - OPL namespaces, one per entity type. Each action becomes a
    `permits` function built from `includes`, one-hop `traverse`, `||`,
    `&&` and `!`.
  - relation tuples from the relationship data (the Cedar entity
    hierarchy), keeping subject sets for positive relations and
    **flattening** relations used under negation
  - snapshot materialisation of entity-attribute conditions, recorded as
    assumptions in the audit report
  - a `keto.yml` with strict mode and a `max_read_depth` computed from
    the longest subject-set chain
  - a per-rule **untranslatable report** for request-context, numeric
    and temporal conditions, which are folded fail-closed
  - the same plain-JSON plan as G4
- **G5 – Translation is sound.** For every generated artifact, the tool
  proves (preferred) or exhaustively checks that the effective permissions are a
  **subset** of what the source policy allows (soundness). It also reports
  any allowed access that could not be expressed on the target
  (completeness gaps). It never fails open.
- **G6 – Access diff.** For any change, show who gains or loses which
  actions on which resources, in human-readable form.
- **G7 – Drift detection.** Read the live Lake Formation, IAM, AgentCore
  Policy/Gateway, Google Cloud UAP / Agent Gateway, and Ory Keto
  (namespaces and tuples) state and report differences from the generated configuration,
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
- Targets other than Lake Formation/IAM, AgentCore Policy/Gateway,
  Gemini Enterprise Agent Platform (Agent Gateway / IAM UAPs), and Ory
  Keto.
- Model-evaluated controls as a *verified* target. Google's Semantic
  Governance policies (natural-language constraints judged by an LLM)
  and Model Armor are probabilistic. We may generate them as extra
  defense in depth, but they never count toward the soundness or
  no-holes guarantees.
- Authoring policy in natural language. AgentCore's own NL-to-Cedar
  feature can be used upstream, but the reviewed source of truth is the
  policy file.
- Dogwood `guardrails` blocks and AgentCore output effects
  (`suppressOutput`, `interruptOutput`, `redactOutput`, `redactInput`) in
  the source. They are non-deterministic or outside permit/forbid.
  Dogwood **temporal** blocks *are* in scope, in a restricted profile
  (§6).
- Proving trace-level temporal properties, such as "at most N per
  window". These reach *tested* assurance, through Dogwood replay, in the
  MVP.

## 6. Source Policy Language

**Decided: Cedar** ([ADR-0001](docs/adr/0001-source-policy-language.md),
accepted 2026-12-11), behind a language-neutral IR.

Why:
- It is the only evaluated language whose formal analysis is a
  maintained, formally verified tool: SymCC with cvc5, proven sound and
  complete in Lean. The alternatives (XACML/ALFA, OPA/Rego, Cerbos) also
  proved the invariants, but only with encoders we would write and keep
  honest by differential testing.
- It is native to AgentCore Policy. That target is an AST rewrite whose
  soundness SymCC proves, not a semantic compiler.
- It scored highest in the bake-off (386/500, against 319, 310 and 288),
  and the lead held under every sensitivity variation.

Evidence: `docs/research/candidates/` (desk research on 8 candidates)
and `spikes/policy-language/` (4 reproducible spikes).

Trade-offs accepted:
- **No standards-body ratification.** Cedar is a CNCF Sandbox project
  from AWS. XACML 3.0 was the standards-body option. ALFA itself was
  never ratified: it is an OASIS 2015 Working Draft, and its IETF draft
  expired. XACML's successor, ACAL 1.0, is at Committee Spec Draft
  stage.
- **Analysis tooling is Rust-only.** The tool is written in Python
  ([ADR-0003](docs/adr/0003-implementation-language.md)), so it drives
  the pinned `cedar` and `dogwood` CLIs through one adapter.
- **Experimental row filters.** They come from Cedar's experimental
  partial evaluation, outside SymCC.
- **No proof certificates** from SymCC yet.

**Revision 1 (2026-12-12):**

- **Dogwood temporal profile.** Agent-plane rules may use Dogwood
  `when temporal { … }` in `.dw` files. Allowed: `formerly`, `since`,
  and `count`/`sum`, with `tp(t)` scoped inside the operator. Not
  allowed: `unless temporal`, negated temporal blocks, `previous`,
  macros, guardrails and output effects. The AgentCore quotas apply.
  - The verifier lowers the profile with `dogwood lower` (proved correct
    in Lean) and analyses it with SymCC, treating temporal conditions as
    free booleans. Results are reported as "proved modulo history".
  - Trace properties are tested by replay through the Dogwood reference
    evaluator.
  - Targets without temporal support get the proved fail-closed folding.
- **ReBAC.** Zanzibar-style relationships are a supported pattern:
  - `Userset` entities;
  - hierarchy edges for tuples, subject sets and nested groups;
  - an attribute path for one-hop tuple-to-userset;
  - declared derivation rules for recursive inheritance.

  SymCC proves ReBAC invariants for all relationship graphs. Recursive
  rewrites that use intersection or exclusion cannot be expressed. That
  limits importing Zanzibar models, not targeting Keto.

  Evidence: `spikes/policy-language/rebac-keto/` and
  `spikes/policy-language/dogwood/`.

**OpenID AuthZEN** remains relevant as a runtime request/response format
(Cedar's request model maps closely to it). It is not a policy
language.

The tool uses an **internal intermediate representation (IR)** so that
the choice of source language stays a front-end decision. Verification
and translation run on the IR. An XACML/ALFA front end could be added
later; the XACML spike showed it is feasible, at the cost of owning an
encoder.

## 7. Key Concepts and Mapping to the Initial Targets

### 7a. AWS Lake Formation and IAM

| Source policy concept | Lake Formation / IAM realization |
|---|---|
| Resource attribute (e.g. `classification`, `domain`, `region`) | LF-Tag key and allowed values, assigned to database/table/column |
| Subject attribute / role | IAM role (principal); IAM principal tags where ABAC grants are used. Users who share a role (`User in Role`) carry their attributes as IdP session tags; grants go to the role |
| Action (`read`, `describe`, `write`, `alter`, `drop`) | LF permissions (`SELECT`, `DESCRIBE`, `INSERT`, `DELETE`, `ALTER`, `DROP`, …) |
| Permit rule over attribute conjunction/disjunction | LF-Tag expression grant (AND across keys, OR within a key's values) |
| Row/column predicate | Data cells filter |
| Deny / exception | No native deny in LF. Compile by **narrowing** grants (tag refinement or filters). If narrowing cannot be expressed exactly, **fail compilation** |
| Administrative policy (who can grant, tag, or change policy) | LF data lake admins, `GRANTABLE` options, LF-Tag permissions, IAM policy on `lakeformation:*` / `glue:*` |

### 7b. Amazon Bedrock AgentCore Policy and Gateway

Details and sources: [docs/research/agentcore-policy.md](docs/research/agentcore-policy.md).
Policy in AgentCore has been GA since 2026-03-03.

| Source policy concept | AgentCore realization |
|---|---|
| Subject attribute / role | `AgentCore::OAuthUser`: `sub` becomes the ID, and every other JWT claim (including `iss`) becomes a **string** tag (`principal.getTag("role")`). Numbers and booleans are stringified, arrays and objects are JSON-encoded, nested paths can't be addressed, and null claims produce no tag. `AgentCore::IamEntity` has `id` (role ARN without session) and no tags. No custom attributes or new entity types |
| Action | Gateway tool, `AgentCore::Action::"<Target>___<tool>"`. No wildcards in action names |
| Resource | `AgentCore::Gateway::"<gateway ARN>"`. A specific action must be paired with `resource ==` a gateway ARN; an unconstrained action needs `resource is AgentCore::Gateway`, which spans **every gateway attached to the engine**. The data the tool reaches is outside the gateway's view, so it must be governed by the matching data-plane policy (7a) |
| Condition on request data | `when { context.input.<param> … }` only. JSON `number` becomes Cedar `decimal`: parsed as a double and rounded half-to-even to 4 places, while the tool receives the unrounded value (measured; `spikes/platform-probes/agentcore-decimal/`). Numeric bounds are therefore tightened by leaf polarity. No regex, only `like`. Optional parameters must be guarded with `has` or creation fails |
| Permit / deny | Cedar `permit` / `forbid`, one statement per policy. Default deny, forbid overrides permit, and an engine with no policies denies everything. This matches source semantics natively, unlike LF. `tools/list` is filtered to permitted tools |
| Non-standard extensions | Dogwood: `when guardrails` (non-deterministic) and `when temporal` (scoped to a caller-chosen session) conditions, plus output effects (`suppressOutput`, `interruptOutput`, `redactOutput`, `redactInput`). Not used by the MVP translator |
| Rollout safety | **Two levels.** Engine attachment `mode` is `LOG_ONLY` or `ENFORCE`; engine-level LOG_ONLY lets every call through. Each policy also has `enforcementMode` `ACTIVE` or `LOG_ONLY`, and a LOG_ONLY policy never affects decisions. One engine per gateway; one engine may serve many gateways |
| Administrative policy | IAM `bedrock-agentcore:{Create,Update,Delete}Policy`, `…PolicyEngine`, `UpdateGateway`; permission-only gates `ManageResourceScopedPolicy` vs `ManageAdminPolicy` (wildcard-resource policies). The gateway execution role needs `AuthorizeAction`, `PartiallyAuthorizeActions`, `GetPolicyEngine` |
| Built-in analysis | Runs only on create/update of a policy, against the other policies in the engine. It can be skipped per policy (`IGNORE_ALL_FINDINGS`), and results come back only as free text in `statusReasons`. Treated as a secondary signal only; our verifier is authoritative |

### 7c. Google Cloud Gemini Enterprise Agent Platform (Agent Gateway)

Details and sources: [docs/research/gcp-agent-gateway.md](docs/research/gcp-agent-gateway.md).

| Source policy concept | Agent Gateway realization |
|---|---|
| Subject attribute / role | **Agent identity only.** One agent is `principal://agents.global.org-ORG.system.id.goog/resources/SERVICE/PATH` (or `proj-N` trust domain). Groups of agents are `principalSet://TD/*`, `…/attribute.container/projects/N`, or `…/attribute.platformContainer/SERVICE/projects/N`, and `excludedPrincipals` is supported. Egress IAM is evaluated **strictly against the agent identity**: rules **can't condition on the end user**. End-user limits apply only downstream, through the scopes of the delegated (3LO) token, or at ingress (`CLIENT_TO_AGENT`) authz policies |
| Action | Permission `iap.googleapis.com/resources.egressViaIAP` (classic name `iap.resources.egressViaIAP`, which is what dry-run logs show), refined in CEL by `destination.agent_registry.mcp_server.method` and `.tool.name`. UAP rules also accept `role:` entries and wildcards (`iap.googleapis.com/*.*`) that grant egress implicitly |
| Resource | Registered MCP server / tool / prompt / resource / agent / endpoint in Agent Registry (`destination.agent_registry.*`, `destination.is_registered`); unregistered destinations matched on host/path/method |
| CEL expressiveness | `==`, `!=`, `in`, `&&`, `\|\|`, `!` only. `startsWith`/`endsWith`/`contains` only on unregistered host/path. No numeric comparison, regex, or argument attributes. Decidable (SMT over strings and booleans, plus a finite set of registered tools) |
| Condition on tool metadata | `tool.annotations.read_only_hint`, `destructive_hint`, `idempotent_hint`, `open_world_hint` (booleans, `==`/`!=`) |
| Condition on tool input parameters | **Not expressible.** UAP CEL has no argument attributes. Authz policy `mcp.methods[].params` matches parameter **names**, such as the tool name under `tools/call`, not argument values. Only a custom `CONTENT_AUTHZ` ext_proc extension could inspect arguments, and that is outside what we can verify. Such rules are reported as untranslatable |
| Authz policy tool matching | `mcp` block: methods (`tools/list`, `tools/call`, …) and `params` with exact / prefix / suffix / contains and `ignoreCase`. Evaluated CUSTOM → DENY → ALLOW. Up to 4 policies per egress gateway; 5 httpRules, 10 methods, 10 params per policy |
| Permit / deny | IAM order: PAB eligibility, then any DENY (deny policies and UAP DENY rules, bound or inherited), then any ALLOW (UAP ALLOW **or** a classic allow policy granting `roles/iap.egressor`; the V2 interaction of the latter is unverified). Egress default deny. **Ingress is not default-deny.** Effective model: `PAB ∧ ¬DENY ∧ (UAP ALLOW ∨ egressor) ∧ authz-layer` |
| Gateway evaluation order | `REQUEST_AUTHZ` (IAP/UAP) first, failing fast, then `CONTENT_AUTHZ` (Model Armor, semantic governance) |
| Outer boundary | Principal Access Boundary on the agent identity. It restricts egress only with enforcement version ≥ 2, and only at org/folder/project granularity |
| Rollout safety | UAP `iamEnforcementMode: DRY_RUN` → `ENFORCED` (DRY_RUN while the metadata key is present). Authz extensions default to `failOpen: false`; `timeout` is required (10–10000 ms) |
| Administrative policy | `roles/iam.accessPolicyAdmin`, policy-binding admin, `networkservices.agentGateways.use`, Agent Registry write, and the org constraint `iam.managed.disableAccessPolicyBindings` (must be off for bindings) |

### 7d. Ory Keto (Zanzibar ReBAC)

Details and sources: [docs/research/ory-keto.md](docs/research/ory-keto.md).
Prototype: `spikes/policy-language/rebac-keto/`.

| Source policy concept | Keto realization |
|---|---|
| Entity type (`Folder`, `Document`, `Group`, `User`) | OPL namespace (`class X implements Namespace`) |
| Relationship (`User`/`Group in Userset::"T:o#rel"`) | Relation tuple `T:o#rel@user` or `T:o#rel@Group:g#members` |
| Nested group, recursive inheritance (`Userset in Userset`) | Subject-set tuple `T:o#rel@T':o'#rel'` |
| `principal in resource.rel` | `this.related.rel.includes(ctx.subject)` |
| `principal in resource.attr.rel` (one-hop TTU) | `this.related.attr.traverse((x) => x.related.rel.includes(ctx.subject))` |
| Action | `permits.<action> = (permit bodies) && !(forbid bodies)` |
| Entity-attribute condition (public flag, contractor exception) | Materialised into a relation for the snapshot. A stale materialised **forbid** fails open, so drift must re-check it |
| Request context, numbers, temporal | **Not expressible** (Keto `Context` has only `subject`). Folded fail-closed and reported |
| Wildcard subject (`user:*`) | Not supported. Materialised per known user |
| Permit / deny | No deny effect. Exclusion via `!`. Default deny. Unknown permit → check error |
| Depth | `limit.max_read_depth` default 5; each hop costs 2 (measured). Exhaustion silently denies a positive path and **allows** through `!` (observed on v26.2.0) |
| Consistency | No snaptokens: checks read the latest data |
| Administrative policy | Write API (port 4467) has no built-in authorization; it must not be exposed. Namespaces are a config file |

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
10. Principal attributes from session tags that the user can set or
    influence (a role trust policy that allows `sts:TagSession` for keys
    the IdP does not assert), or attributes with no declared trusted
    source. A user who sets their own `department` or `employee_id`
    chooses their own access. A list-valued attribute packed into one
    tag (`"sales,finance"`) and matched with `like` over-matches; the
    lakehouse target encodes sets as closed tag values instead (lint L9).

### 8b. AgentCore Policy / Gateway

1. Gateways in scope with **no policy engine attached** (including an
   engine detached by a full-replace `UpdateGateway` that omits
   `policyEngineConfiguration`, which is unverified), an engine attached
   in `LOG_ONLY` where enforcement is required, or **forbid policies set
   to per-policy `LOG_ONLY`**, which silently stop denying.
2. Over-broad scope. Examples: a permit with an unconstrained action
   over `resource is AgentCore::Gateway`, which spans every gateway
   attached to the engine; one engine shared by gateways with different
   trust levels; and conditions that match on target or tool-name
   patterns, so tools added later are covered automatically.
3. Policies whose `when` conditions are always true (always-allow) or
   unsatisfiable (dead rules). AgentCore's own analysis is weak and can
   be bypassed (`IGNORE_ALL_FINDINGS`), so our verifier must find these
   independently.
4. Principal tags drawn from JWT claims the end user or an untrusted IdP
   can influence. This includes `like` patterns over stringified array
   claims that over-match (`*admin*` matches `not-admin`), and policies
   that do not pin `iss`.
5. Tools reachable **without going through the gateway**. Examples: the
   agent's role can invoke the target Lambda directly, or the MCP server
   or API is reachable on the network.
6. Outbound credentials (OAuth scopes or IAM role) for a gateway target
   that grant far more than any permitted tool call needs.
7. Agent-to-data escalation: a permitted tool queries Lake Formation
   data as a service role broader than the calling principal's own data
   access (a confused deputy between the two targets).
8. Drift: policies, engines, `enforcementMode`, or `validationMode`
   changed outside the tool, including policies created with natural-
   language authoring in the console. Terraform can't set per-policy
   `enforcementMode`, which is an IaC gap.
9. Rules that rely on Dogwood `guardrails` or `temporal` conditions.
   The verifier treats them as free booleans, which over-approximates
   access ("proved modulo history"). It also flags these cases:
   - reset-sensitive temporal conditions (`DW-SESSION-1`), which a new
     caller-chosen session ID lifts. These are rate or budget
     **forbids**, and **permits** that bound history from above, such as
     `count < n`. Only a permit condition that needs past events to be
     present (`formerly`, `count >= n`) fails closed on reset
     (`DW-SESSION-0`; ADR-0002);
   - `tp(t)` outside the temporal operator's scope (`DW-TP-1`), which
     validates but changes meaning;
   - `unless temporal` or negated temporal blocks (`DW-POL-1`);
   - guardrail-gated permits, which are non-deterministic.
10. Gateway execution-role misconfiguration. For example, a missing
    `GetPolicyEngine` permission makes LOG_ONLY fail silently.
11. Numeric argument bounds emitted without the polarity tightening
    (for example `amount <= 500.0` in a permit). AgentCore rounds the
    argument to 4 places but passes the unrounded value to the tool, so
    such a permit admits amounts up to 500.00005.

### 8c. Gemini Enterprise Agent Platform / Agent Gateway

1. Agents deployed **without an Agent Identity**, or reaching MCP servers
   **without going through Agent Gateway**. This includes egress paths
   that skip the gateway, and service-account credentials used
   alongside the agent identity.
2. Bindings left at `DRY_RUN` (the metadata key still present) where the
   policy says they should be enforced, or authz extensions set to
   `failOpen: true`.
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
8. The `iam.managed.disableAccessPolicyBindings` constraint, or UAPs
   inherited from folder/org bindings, overriding or shadowing the
   generated project/gateway bindings. The drift check must walk up the
   hierarchy, because binding searches return only direct bindings.
9. Drift: policies, bindings, or Agent Registry entries changed outside
   the tool.
10. **Parallel grant path:** a classic IAM allow policy granting
    `roles/iap.egressor` to an agent, outside the generated UAPs.
11. **Implicit grants:** UAP rules that use `role:` entries or permission
    wildcards (`iap.googleapis.com/*.*`), which grant egress without
    naming it. The verifier expands them before analysis.
12. **Default-allow ingress:** client-to-agent gateways with no authz
    policy.
13. **Loose tool-name matching** in authz policies (prefix, suffix,
    contains, `ignoreCase`), which covers tools added later.
14. PAB policies with enforcement version below 2, which don't restrict
    agent egress at all.
15. Treating Semantic Governance or Model Armor as an access control.
    These are LLM-evaluated and must never be counted toward the
    invariants.
16. **Unenforced end-user and argument rules:** a source rule that
    conditions on the end user or on tool arguments, deployed to Google
    without a compensating control. The compiler must report these, and
    the audit report lists them as gaps.

### 8d. Ory Keto

1. `limit.max_read_depth` below the depth that the relationship data
   needs. Valid access is then silently denied (default 5; each hop
   costs 2).
2. **Relations used under `!` that are reachable only through subject
   sets deeper than the depth limit.** Depth exhaustion then turns the
   exclusion into an allow (observed on v26.2.0). The translator
   flattens these relations, and the verifier rejects nested subject
   sets in them.
3. Strict mode off. Tuples written directly on a permit name then grant
   access.
4. A namespace file that fails to parse. The server still starts, and
   every check fails with "Unknown namespace".
5. Cycles in relationship data. SymCC assumes an acyclic hierarchy, and
   Keto skips visited nodes.
6. Stale materialised relations. A materialised forbid (attribute-based
   exception) that is stale **fails open**.
7. The write API exposed or reachable by applications or users other
   than the tool. Anyone who can write tuples can grant themselves
   access.
8. Tuples or namespaces changed outside the tool (drift). This includes
   applications writing relationships directly: the tool owns every
   tuple (ADR-0002), so any tuple it did not generate is drift.
9. Applications that call Keto with a request-level `max-depth` lower
   than the configured one (same effect as items 1 and 2).

## 9. Workflow

```
policy/*.cedar, *.dw ──► lint ──► compile to IR ──► verify (invariants, holes)
                                               │
                                               ▼
                                 translate ──► lakeformation plan (JSON)
                                               │        └─► IaC (Terraform/CFN)
                                               ├─► agentcore plan (Cedar + JSON)
                                               │        └─► IaC (Terraform/CFN)
                                               ├─► gcp agent-gateway plan (UAP + authz policy JSON)
                                               │        └─► IaC (Terraform / gcloud)
                                               ├─► keto plan (OPL + tuples + keto.yml)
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
  produces the same decisions as the AgentCore deployment on every case
  that Google **can** express. Cases that depend on the end user's role
  or on tool-argument values (the reference scenario's A0–A2) are
  reported as untranslatable at compile time and listed as gaps in the
  audit report. In the opt-in per-role-class mode (ADR-0002), A0/A1
  are enforced and only A2 remains a gap. They are never found by a
  failing test.
- The ReBAC reference policy compiles to Ory Keto. Loaded into a test
  Keto, it gives the same decision as Cedar on every request in the
  relationship snapshot that Keto can express. Context and temporal
  rules are reported as untranslatable. No request is allowed by Keto
  and denied by Cedar.
- The no-holes invariants and translation soundness for the reference
  policy are **formally proven** for all four targets. For Keto, a live
  differential check is also required, because the depth limits sit
  outside the model. Any property that
  only reaches exhaustive or tested assurance is listed in the audit
  report with a reason.
- Each verification run produces the G3b audit report: a readable
  report plus JSON, with input hashes, the result and assurance level
  for each property, counterexamples, assumptions, and traceability
  from source rules to target rules. An independent reviewer can
  understand it without running the tool.
- The verifier detects every seeded defect in a test corpus that covers
  all of the hole classes in §8a, §8b, §8c and §8d, plus logic conflicts and coverage gaps,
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
  reading the live gateway.
- AgentCore's generated Cedar schema **can't be exported**. We rebuild
  it (AWS's open-source `cedar-policy-mcp-schema-generator` plus an
  AgentCore stub) and check the rebuild against real `CreatePolicy`
  validation in CI. Offline Cedar validation and analysis then run
  against the rebuilt schema.
- Policy in AgentCore is GA (2026-03-03) in the listed commercial
  Regions and GovCloud (US-West), but not China. Guardrails in policy
  are GA (2026-06-17); temporal policies have a narrower Region list;
  IAM origin identity is still Preview.
- AgentCore quotas (not adjustable): 1,000 engines per Region; 1,000
  policies per engine; 10 KB per policy and 200 KB total per resource;
  a 400 KB schema per engine, summed across attached gateways.
  Engine and policy names must match `[A-Za-z][A-Za-z0-9_]*`, at most
  48 characters, and policy names may need to be unique within the
  account. The `<Target>___<tool>` action naming is fixed.
- Deployment order and API behavior: gateways must exist before
  policies, because policies refer to gateway ARNs. Policy creation is
  asynchronous (202, then poll for `ACTIVE` or `CREATE_FAILED`).
  CloudFormation covers engines, policies (Cedar/Dogwood,
  `EnforcementMode`) and gateway attachment. Terraform (aws provider
  ≥ 6.75) covers engines and policies but supports Cedar only, with no
  `enforcement_mode`.
- Google Cloud: agents run on a service that supports Agent Identity
  (Agent Runtime, Gemini Enterprise, Cloud Run, GKE), and every in-scope
  tool call goes through Agent Gateway.
- Google Cloud status: Agent Gateway has been GA since 2026-06-18 (GKE
  is Preview, cross-cloud is Limited Preview, ALB-as-gateway is
  Preview). Agent Identity has been GA since 2026-04-22, but its API is
  Preview. UAPs for Agent Platform have been GA since 2026-08-31, though
  the UAP overview still describes only egress-only policies as GA.
  Semantic Governance is Preview. Access policies exist in both the
  `v3` and `v3beta` APIs (the Agent Platform docs use v3beta); the
  translator pins to tested versions.
- Google Cloud limits: at most 100 rules and 500 principals per UAP; at
  most 5 UAPs per resource and 5 bindings per UAP. Binding conditions
  are allowed only on PAB bindings. The translator splits or rejects
  output that exceeds these limits.
- Google Cloud IaC: Terraform `google`/`google-beta` covers UAPs
  (`google_iam_*_access_policy`, `google_iam_*_policy_binding`), PAB,
  Agent Gateway, authz extensions and policies, Agent Registry, and
  Agent Identity auth providers. It has nothing for Semantic Governance.
- Ory Keto: OSS v26.2.0 (CalVer; the OSS build ships only `.0`
  releases, and fixes between them are Enterprise-only). The tool owns
  the namespaces (OPL) and every relationship tuple, all generated from
  the relationship snapshot (ADR-0002). Applications change
  relationships through the snapshot, not the Keto write API. The
  generated config requires strict mode.
- Dogwood: `dogwood-cli` 1.2.1 (AWS, Apache-2.0, not part of
  cedar-policy or CNCF). It pins `cedar-policy` 4.14 while our
  toolchain uses 4.15. Temporal policies have a narrower AgentCore
  Region list, and Dogwood definitions need CloudFormation/CDK.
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
| Google's gateway can't condition on the end user or on tool-argument values | The IR carries per-target capability flags. Unsupported conditions fail compilation and are listed per rule in the audit report, never widened. Compensating designs are open question #8 |
| Keto's depth limit makes access silently wrong. Positive paths are denied; exclusions are dropped (fail-open) | Compute and set `max_read_depth`. Flatten relations used under negation. Diff exhaustively against a live Keto in CI and at drift checks |
| Dogwood is young (v1.x, about 2 months old, single vendor; its interpreter is "not for production") and could change or stall | Keep temporal rules in a separate, small profile that lowers to plain Cedar. Pin the version. Replay suites detect semantic changes |
| Caller-chosen session IDs reset temporal limits | Rate and budget forbids count as defence in depth, never as access control, unless the session ID is server-assigned (ADR-0002; was open question #10) |
| The targets model principals differently (IAM roles, JWT claims, SPIFFE agent identities) | A principal-mapping layer in the IR, verified so a person's agent never exceeds that person's data access |

## 13. Open Questions

1. ~~**Source language**~~ **Resolved:** Cedar (ADR-0001). Whether to add
   more front ends to the IR is deferred.
2. **IaC output:** Terraform, CloudFormation/CDK, or both for the MVP?
3. **Lake Formation ABAC scope:** *Partly resolved.* Use only LF-Tag
   expression grants to roles, or also principal-attribute (IAM tag)
   based grants? This depends on regional and feature availability.
   - Principals are users in a shared role, with attributes from IdP
     session tags (`role_type`, `authztools-ngl.2`). The direct
     translator grants a role only what holds for every tag value, and
     reports the rest as fail-closed gaps.
   - In `terraform-aws-lakehouse` accounts, `authztools` owns the policy
     and the module enforces it, with conditioned (`native_grant`) or
     attribute-role grants
     ([ADR-0004](docs/adr/0004-lakehouse-policy-authority.md)). The
     `lakehouse-abac` target generates the tenant's attribute mappings,
     including rules that combine session attributes, as one conditioned
     mapping (`require_session_tags`, `native_grant` only). Sets and
     ranks are encoded as closed tag values and rank names; gates such as
     `employment` are condition-only tags. Tenant and
     zone are resource labels only (lint L10), and "never cross-tenant"
     is a standard proved invariant of the generated mappings.
   - Still open: per-user row filters by a principal tag (lakehouse
     sandbox S8; until then the lakehouse target folds row filters
     closed and reports them as untranslatable), and conditioned grants
     from the direct translator.
4. **Verification engine:** *Partly resolved by ADR-0001.* Policy-level
   properties, and target soundness where the target can be expressed
   in Cedar (Lake Formation model, AgentCore), use Cedar SymCC with
   cvc5. Still open:
   - The encoding for the Google UAP CEL subset (decidable, our own Z3
     encoding).
   - Whether to require proof certificates, or a second solver
     re-checking exported SMT-LIB.
   - Where exhaustive enumeration is accepted as a fallback.
5. **Invariants:** Declared in the same language (as test policies), or in
   a separate assertion format (e.g. YAML access tests: "role X can/cannot
   do Y on Z")?
6. ~~**Implementation language**~~ **Resolved:** Python
   ([ADR-0003](docs/adr/0003-implementation-language.md), which
   supersedes the Rust consequence of ADR-0001). The Cedar analysis tools
   (SymCC, TPE) are used as pinned external CLIs behind one adapter. A
   small Rust helper is the fallback for capabilities the CLI does not
   expose.
7. **Agent principal model:** Does an agent act as the end user (OAuth
   token propagation, with claims as principal tags) or as its own
   workload identity (IAM)? How is "an agent's access is at most the
   user's access" checked across targets? Google ties agent identity to
   the hosting resource, with end-user access only through 3LO
   delegation. AWS supports both OAuth-user and IAM principals.
8. ~~**Google end-user and argument rules**~~ **Resolved
   ([ADR-0002](docs/adr/0002-target-gaps-and-ownership.md)):** (a) by
   default, with (b) per-role-class agent identities as an opt-in. (c)
   and (d) are rejected for the MVP. The options considered were:
   - (a) Accept the gap: report it and rely on the downstream 3LO scopes
     and the tool's own checks, listed as assumptions in the audit
     report.
   - (b) Split agent identities per role class, so the agent identity
     stands in for the user's role. This handles A0/A1 but not argument
     bounds.
   - (c) Ship our own `CONTENT_AUTHZ` extension that evaluates the IR.
     This makes us run a policy decision point, which §5 rules out.
   - (d) Ingress authz policies on client-to-agent gateways for
     end-user checks.
9. ~~**Audit report format**~~ **Resolved (2026-12-13; [docs/design/audit-report.md](docs/design/audit-report.md) §8–§10):**
   - **Formats:** JSON (canonical) and Markdown always, HTML for readers
     not on Git; no PDF in the MVP (print the HTML).
   - **Signing:** an in-toto attestation in a DSSE envelope, signed with
     Sigstore keyless (or a KMS key), on by default in the `release`
     profile only.
   - **Frameworks:** no default mapping; example mapping files for SOC 2
     (CC6.1, CC6.3), ISO/IEC 27001:2022 (A.5.15, A.5.18, A.8.3) and NIST
     SP 800-53 (AC-3, AC-6, AC-6(10)) in
     [docs/design/examples/compliance/](docs/design/examples/compliance/README.md).
10. ~~**AgentCore temporal session IDs**~~ **Resolved (ADR-0002):**
    temporal forbids are defence in depth only. They get no credit
    toward the invariants, and the audit report lists them as a
    `temporal` assumption plus a `DW-SESSION-1` note. Revisit if the
    gateway is shown to assign or bind session IDs.
11. ~~**Keto relationship ownership**~~ **Resolved (ADR-0002):** the
    tool generates every tuple from the relationship snapshot, and any
    other live tuple is drift. The original question: does the tool
    generate all tuples
    (the snapshot is the source of truth), or do applications write
    relationships while the tool owns only the namespaces? The latter
    moves materialisation and flattening into a runtime sync, and the
    verifier must re-run on the live tuples.

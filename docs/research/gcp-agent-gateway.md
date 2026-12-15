# Research: Google Cloud Agent Gateway, IAM Unified Access Policies, Agent Identity

Status: research notes for bead authztools-n1f.14. Docs read 2026-12-11.
Every fact cites a source tag (see [Sources](#sources)). **UNVERIFIED** marks
inferences or gaps where the docs say nothing. **INCONSISTENCY** marks places
where Google's docs contradict each other.

## 1. Launch status (as of 2026-12-11)

| Component | Status | Source |
|---|---|---|
| Agent Identity | GA since 2026-04-22 (initial platform release) | [RN] |
| Agent Identity API `agentidentity.googleapis.com` | Preview (2026-06-18) | [RN] |
| Agent Gateway (Agent Runtime / Gemini Enterprise) | GA 2026-06-18 (Private Preview 2026-04-22) | [RN] |
| Agent Registry | GA 2026-06-18 | [RN] |
| IAM Unified Access Policies "for Gemini Enterprise Agent Platform" | GA 2026-08-31 | [RN] |
| Semantic governance policies | Preview (2026-06-29) | [RN], [SG] |
| Agent Gateway for GKE | Preview (2026-11-12) | [RN] |
| Agent Gateway for cross-cloud (any CNCF k8s) | Limited Preview (2026-11-11) | [RN] |
| Regional internal ALB as an Agent Gateway | Preview (2026-12-07) | [RN] |
| Agent Gateway token management policies | Preview (2026-12-08) | [RN] |
| Workforce Identity Federation with Agent Gateway | Preview, limited | [SETUP] |

**INCONSISTENCY:** the UAP overview says "UAPs that include only the
`iap.googleapis.com/resources.egressViaIAP` permission are in General
Availability" and that other UAPs are Preview [OVW]. The 2026-08-31 release
note announces UAPs "for Gemini Enterprise Agent Platform" as GA without that
qualifier [RN]. These agree if read as "GA for the egress use case", which is
all we generate. The IAM policy-types page lists UAPs as v3 and links to the
v3beta reference [PT]. The principal-identifiers page labels UAPs "v3, preview"
[PID].

**API version:** Agent Platform docs use `iam.googleapis.com/v3beta` for
create and bind [CFG]. The `google.iam.v3` (GA) RPC package also contains the
`AccessPolicies` service and `PolicyKind.ACCESS` [V3]. The Terraform
`google_iam_project_access_policy` doc links the **v3** REST API [TF-AP].
Conclusion: both v3 and v3beta expose access policies. Pin to v3 where it
supports the `iap.googleapis.com` condition key. **UNVERIFIED** whether v3 GA
accepts `iap.googleapis.com` conditions; only the v3beta field doc lists that
key (see §4).

## 2. Permission string (resolved)

- The UAP rule format is `{service_fqdn}/{resource}.{verb}` [V3B], so in a
  UAP rule it is **`iap.googleapis.com/resources.egressViaIAP`** [CFG], [OVW].
- `iap.resources.egressViaIAP` is the classic IAM (v1-style) name for the same
  permission. It appears in the Gateway setup prose [SETUP] and as the
  evaluated permission in dry-run audit logs [DRY].
- Generator: emit the FQDN form in UAP `operation.permissions`. Accept both
  forms when parsing logs or live state.
- `operation.permissions` also accepts `role:{role_name}` (ALLOW rules only)
  and wildcard groups such as `aiplatform.googleapis.com/*.*`. There is an
  `excluded_permissions` field. "An empty list matches nothing" [V3B].
  **Verifier note:** a wildcard such as `iap.googleapis.com/*.*` or a
  `role:` entry grants egress implicitly and must be expanded.

## 3. Principals

### 3.1 Agent Identity formats

| Meaning | Format | Allow v1 | Deny v2 | PAB v3 | UAP v3 | Source |
|---|---|---|---|---|---|---|
| Single agent | `principal://TRUST_DOMAIN/resources/SERVICE/RESOURCE_PATH` | Y | Y | N | Y | [PID] |
| All agents in trust domain | `principalSet://TRUST_DOMAIN/*` | Y | Y | N | Y | [PID] |
| All agents in a project | `principalSet://TRUST_DOMAIN/attribute.container/projects/PROJECT_NUMBER` | Y | Y | N | Y | [PID] |
| All agents of one service in a project | `principalSet://TRUST_DOMAIN/attribute.platformContainer/SERVICE/projects/PROJECT_NUMBER` | Y | Y | N | Y | [PID] |
| PAB principal set (project trust domain) | `//agents.global.proj-N.system.id.goog/attribute.container/projects/N` | N | N | Y | N | [PID] |

- Trust domain: `agents.global.org-ORG_ID.system.id.goog` for org projects,
  or `agents.global.proj-PROJECT_NUMBER.system.id.goog` for a project with no
  org [PID], [CFG].
- Per-platform agent paths [CFG]:
  - Agent Runtime: `.../resources/aiplatform/projects/…/reasoningEngines/…`
  - Gemini Enterprise: `.../resources/discoveryengine/projects/…/engines/…`
  - Cloud Run: `.../resources/run/projects/…/services/…`
- Workload Identity Federation principals
  (`principal://iam.googleapis.com/projects/N/locations/global/workloadIdentityPools/POOL/subject/S`)
  are also accepted as agent principals [CFG].
- `urn:agent:...` identifiers are for inventory and catalog lookup only. Do
  not use them in IAM bindings [OVW].
- UAP rules also accept Google accounts, service accounts, groups, workforce
  and workload pools, `principalSet://goog/public:all` (DENY only), and
  `deleted:` principals. `excluded_principals` exists [V3B].
- Agent identity is a SPIFFE ID with an auto-rotated 24-hour X.509
  certificate [IDA]. It is "lifecycle-bound" to the agent [CMP].
- **INCONSISTENCY:** [CFG] writes the generic form as
  `principal://TRUST_DOMAIN/AGENT_UNIQUE_IDENTIFIER`. [PID] writes it as
  `.../resources/SERVICE/RESOURCE_PATH`. The examples agree with [PID].
- **UNVERIFIED:** whether `attribute.platformContainer` sets work in PAB. [PID]
  lists only `attribute.container` for PAB.

### 3.2 End-user (3LO delegated) identity

- Egress IAM policies (allow, deny, PAB, CAA) "evaluate the request strictly
  against the agent identity" [IDA]. **UAP rules cannot condition on the end
  user.** There is no end-user CEL attribute in the UAP attribute set [CFG].
- Delegated calls must satisfy "both the agent's outbound governance policies
  and the delegating user's permissions and consented OAuth scopes" [IDA].
  The user's side is enforced by the downstream resource server through the
  3LO token, which the auth manager brokers. The gateway does not enforce it.
- End-user identity can be checked at **ingress** (`CLIENT_TO_AGENT`) by authz
  policies attached to the gateway [IDA]. The docs give no end-user principal
  string format [IDA].
- Terraform has `google_agent_identity_auth_provider` (+ `_iam`) [TF-LIST].
  **UNVERIFIED:** whether its config exposes the 3LO scopes, which we would
  need for hole class 8c.7.
- **UNVERIFIED:** whether "token management policies" (Preview, 2026-12-08)
  [RN] add policy over delegated tokens.

## 4. UAP rule model and CEL

Rule fields: `description` (≤256 chars), `effect` (`ALLOW` / `DENY`),
`principals[]`, `excluded_principals[]`, `operation.permissions[]`,
`operation.excluded_permissions[]`, and `conditions` (a map from service FQDN
to `{expression}`) [V3B], [TF-AP]. Policy `display_name` ≤63 chars. Parent:
project, folder, or organization [V3B].

Condition keys: `eventarc.googleapis.com`, `iam.googleapis.com` (resource tags
only, boolean ops only), and `iap.googleapis.com` (egress attributes) [V3B].
**INCONSISTENCY:** the Terraform doc lists only the eventarc and iam keys
[TF-AP]. The Agent Platform Terraform example uses `iap.googleapis.com`
conditions [CFG].

IAP CEL attributes [CFG]:
- Registry: `destination.is_registered` (bool),
  `destination.agent_registry.{location,project_id,resource_type}`, where
  `resource_type` is one of `AGENT`, `ENDPOINT`, `MCP_SERVER`, `SKILL`.
- Agent: `destination.agent_registry.agent.name`.
- MCP: `destination.agent_registry.mcp_server.{name,method,tool.name,prompt.name,resource.name}`,
  plus bools `tool.annotations.{read_only_hint,destructive_hint,idempotent_hint,open_world_hint}`.
- Endpoint: `destination.agent_registry.endpoint.name`.
- Unregistered: `destination.unregistered.{host,path,method}`.

**Operators:** `==`, `!=`, `in`, `&&`, `||`, `!`, plus `startsWith()`,
`endsWith()`, `contains()`, which are allowed **only on host and path** [CFG].
There are no numeric comparisons, regex, or `matches()`.

**Tool arguments: not visible to UAP CEL.** No attribute exists for them
[CFG]. The release note lists the condition scope as "tool names, read-only
constraints, HTTP methods, and URL path attributes" [RN].

Legacy model (IAM allow policies, `iapPolicyVersion: V1`):
`roles/iap.egressor` granted on an Agent Registry registry or service. IAM
conditions use `api.getAttribute('iap.googleapis.com/mcp.toolName' …)`,
`mcp.method`, prompt/resource names, `mcp.tool.isReadOnly` and similar flags,
and `request.auth.type` [IAMV1]. Google recommends UAPs instead, but the docs
do not deprecate V1 [IAMV1]. Terraform still ships
`google_iap_agent_registry_{,agent_,endpoint_,mcp_server_}iam_{policy,binding,member}`
[TF-IAP]. **INCONSISTENCY:** [IAMV1] says direct `request.mcp.toolName` access
is unsupported, then uses it in an example.

## 5. Bindings and evaluation semantics

### 5.1 UAP bindings

- A policy binding has a `target.resource` and `policy_kind = ACCESS` [V3B],
  [TF-PB]. Agent Platform docs show two targets: a project
  `//cloudresourcemanager.googleapis.com/projects/P` (all gateways in the
  project enforce it) and a gateway
  `//networkservices.googleapis.com/projects/P/locations/L/agentGateways/G`
  [CFG], [OVW].
- Policy-binding conditions apply **only to PAB** bindings [V3B], [TF-PB]. UAP
  bindings cannot be conditional.
- Terraform has `google_iam_{project,folder,organization}_access_policy` and
  `google_iam_{projects,folders,organizations}_policy_binding` [TF-LIST]. So
  UAPs can be *created* at folder and org level. **UNVERIFIED:** whether a
  folder or org binding is honored by Agent Gateway. The IAM policy-types page
  says evaluation includes "inherited UAPs" [PT], but Agent Platform docs show
  only project and gateway targets [MGR].
- Prerequisite: the managed constraint
  `constraints/iam.managed.disableAccessPolicyBindings` must be off. It is on
  by default for new organizations [CFG], [SETUP].
  **Correction (2026-12-15):** the organization policy constraints
  reference lists the name as `constraints/iam.managed.disableAccessPolicyBinding`
  (singular). The Agent Platform pages above write it with a trailing s.
  `authztools google preflight` tries the singular name first.
- A UAP cannot be deleted while bindings reference it [MGR].

### 5.2 Combining across UAPs, allow, deny, PAB

From the IAM policy-types page [PT]:
1. **PAB first.** If the principal is not eligible for the resource, access
   is blocked. If no PAB applies, this step passes.
2. **Deny.** Deny policies plus UAP DENY rules, bound or inherited. Any match
   blocks access.
3. **Allow.** Allow policies plus UAP ALLOW rules, bound or inherited. A
   grant from either one is enough.

Gateway-specific statements: "Deny rules are evaluated first … access is
immediately blocked, even if a parallel allow rule also evaluates to `true`."
"Agent Gateway already enforces default-deny when no `ALLOW` rule matches"
[CFG]. Rules are evaluated independently [V3B].

Implications:
- **The union of grant paths includes classic allow policies.**
  `roles/iap.egressor` (V1 model) granted in an ordinary IAM allow policy is a
  second ALLOW path next to UAP ALLOW rules [PT], [IAMV1]. **UNVERIFIED:**
  whether IAP V2 evaluation actually consults allow policies. The general IAM
  model says it does. The verifier should treat any egressor grant as an
  allow.
- PAB: `iap.googleapis.com/*` is blocked by PAB **enforcement version ≥2**
  [PABP]. PAB therefore constrains egress only when the PAB policy pins
  `enforcementVersion` ≥2 (or "latest"). PAB rules list only orgs, folders,
  and projects (≤500), so a PAB can restrict which **projects'** destinations
  an agent can reach, not individual tools [V3B]. PAB eligibility is the union
  of all PABs bound to the principal set, and a principal with no PAB is
  unrestricted [PAB].
- Limits [Q]: 100 rules per UAP, 500 unique principals per UAP, 100
  groups/domains per UAP, each UAP bound to ≤5 resources, ≤5 UAPs per
  resource. PAB: 500 rules, 10 PABs per principal set, ≤10 operators in a
  binding condition. **UNVERIFIED:** maximum CEL condition length for UAP
  rules. (The 250-char / 10-subexpression limit is for PAB binding conditions
  [V3B].)

### 5.3 Gateway authz policies (`networksecurity` AuthzPolicy)

- Order on the egress gateway: `REQUEST_AUTHZ` (IAP/UAP) runs first and "if
  the request fails this check, it is immediately rejected". `CONTENT_AUTHZ`
  (Model Armor, semantic governance, custom `ext_proc`) runs next [DEL].
- Within AuthzPolicies the order is CUSTOM, then DENY, then ALLOW. If no
  ALLOW policy exists, the request is allowed. If ALLOW policies exist and
  none match, it is denied [AZP]. Egress Agent Gateway adds its own default
  deny: with no authz policy attached it "blocks all outbound traffic" and
  requires a UAP allow [SETUP]. Ingress (`CLIENT_TO_AGENT`) is **not** default
  deny [SETUP].
- **MCP matching** (`to.operations[].mcp`), allowed only when the policy
  targets an AgentGateway [TF-AZ]:
  - `methods[].name`: `tools` / `prompts` / `resources` (all sub-methods), the
    list methods, or `prompts/get`, `tools/call`, `resources/subscribe`,
    `resources/unsubscribe`, `resources/read`. Params are allowed only on the
    last group [AZP], [TF-AZ].
  - `params[]` is a StringMatch with `exact | prefix | suffix | contains` and
    `ignoreCase` [AZP]. Terraform describes it as a match "on the MCP method
    parameter **name**" [TF-AZ]. The Google example matches tool names
    (`get_weather`) under `tools/call` [DEL]. **Conclusion (inferred):**
    `params` matches the tool, prompt, or resource *name*, **not argument
    values**. No numeric or argument-value matching exists.
  - `baseProtocolMethodsOption` defaults to `SKIP_BASE_PROTOCOL_METHODS`.
    ALLOW policies need `MATCH_BASE_PROTOCOL_METHODS` or the MCP session
    cannot initialize [AZP], [DEL].
  - `when`: CEL ANDed with from/to [AZP]. Documented examples use only
    `request.headers[...]` [DEL]. **UNVERIFIED:** the full attribute set.
- Limits: ≤4 authz policies per egress gateway and 1 `CONTENT_AUTHZ` on
  ingress [DEL]. Per policy: ≤5 httpRules, 1 operation, 1 source, ≤10 MCP
  methods, ≤10 MCP params, ≤10 hosts/paths/headers [AZP].
  `policyProfile` defaults to `REQUEST_AUTHZ` and is immutable. Only CUSTOM is
  allowed with `CONTENT_AUTHZ` [AZP].
- `from.sources[].principals` match client-certificate SANs and need frontend
  mTLS [AZP]. **UNVERIFIED:** whether egress gateway policies can match
  agent-identity SPIFFE SANs this way.
- Multiple custom policies with the same profile: "execution order is not
  guaranteed" [DEL].

### 5.4 Authz extension `failOpen`

- **Default is `false`** (fail closed: 500 before headers, stream reset
  after) [SE], [TF-AE]. `timeout` is required, 10–10000 ms, with no default
  [SE]. Examples use `failOpen: false`, `timeout: 1s` [DEL], [SG].
- `metadata.iapPolicyVersion`: `V2` = UAP, `V1` = legacy allow policies
  [SETUP], [DEL]. `metadata.iamEnforcementMode: "DRY_RUN"` = audit only.
  Removing the key enforces. The console writes `"ENFORCED"` on create [CFG].
  Semantic governance uses `sgpEnforcementMode: DRY_RUN` and
  `sgpUserIntentMatching` [SG].

### 5.5 Dry-run report

No dedicated API exists. It is a SQL query (Observability Analytics or
BigQuery) over logs. UAP rows have `protoPayload.metadata.dryRun=true` and
`authorizationInfo.granted=false`. Semantic governance rows have
`jsonPayload.verdict="DENY"` [DRY]. The UAP audit filter is
`protoPayload.serviceName="iap.googleapis.com"` plus
`metadata.iapPolicyVersion="v2"` [CFG].

### 5.6 Semantic governance

Semantic governance uses natural-language constraints (≤5,000 chars) that an
LLM evaluates. It is explicitly non-deterministic ("LLMs are probabilistic")
[SG]. It is bound as a `CONTENT_AUTHZ` CUSTOM policy. The documented `when`
routes only model-inference paths (`:generateContent`), and the docs warn that
broadening it means MCP tool calls are not evaluated [SG]. **It cannot be a
formal-verification target.**

## 6. Gateway placement and bypass

- Modes: `AGENT_TO_ANYWHERE` (egress) and `CLIENT_TO_AGENT` (ingress). Agent
  Runtime supports both. Gemini Enterprise supports egress only [SETUP].
- Region and project rules: an Agent Runtime agent must be in the same region
  as its gateway. Egress agents can be in any project, but cross-project
  destinations must be registered in the gateway's project [SETUP].
- VPC-SC is supported only for gateways created after 2026-09-08 [SETUP].
- The docs never claim that agents *cannot* bypass the gateway [SETUP].
  Traffic from unidentified agents is blocked *at* the gateway. Nothing
  documents blocking egress that skips it. Hole class 8c.1 stands.

## 7. Terraform availability (verified against provider repo)

Both `google` and `google-beta` include these resources [TF-LIST]:
- `google_iam_{project,folder,organization}_access_policy` (UAP, links v3 API)
- `google_iam_{projects,folders,organizations}_policy_binding`
  (`policy_kind = "ACCESS"` or `"PRINCIPAL_ACCESS_BOUNDARY"`)
- `google_iam_principal_access_boundary_policy`
- `google_network_services_agent_gateway`
- `google_network_services_authz_extension`
- `google_network_security_authz_policy` (with an `mcp` block)
- `google_iap_agent_registry{,_agent,_endpoint,_mcp_server}_iam_*` (legacy V1)
- `google_agent_registry_{service,binding,skill,skill_revision}`
- `google_agent_identity_auth_provider` (+ `_iam`)

There is no Terraform for semantic governance policies [SG] (not in the
listing [TF-LIST]).

**Read APIs for drift:** `AccessPolicies.{Get,List}`,
`SearchAccessPolicyBindings` (bindings of a policy), and
`PolicyBindings.SearchTargetPolicyBindings` (bindings *directly* on a target;
inherited bindings need a walk up the hierarchy) [V3B].

## 8. Corrections/additions for intent.md

**§7c table:**
1. *Subject row:* replace the single principal example with the four
   documented forms: `principal://agents.global.org-ORG.system.id.goog/resources/SERVICE/…`,
   `principalSet://TD/*`, `…/attribute.container/projects/N`, and
   `…/attribute.platformContainer/SERVICE/projects/N` [PID]. Say "Role-like
   grouping must be expanded into explicit principals **or mapped to a
   documented principalSet (project / service-in-project / trust domain)**".
   Add that `excludedPrincipals` exists. Add: "UAPs cannot condition on the
   end user. Delegated end-user limits are enforced only by the downstream
   service via the 3LO token and its scopes, and at ingress by
   `CLIENT_TO_AGENT` authz policies."
2. *Action row:* write the permission as
   `iap.googleapis.com/resources.egressViaIAP` (the UAP form).
   `iap.resources.egressViaIAP` is the same permission in classic/log
   notation.
3. *Condition on tool input parameters:* **Correct this row.** The authz
   policy MCP `params` match is on the method parameter *name* (tool, prompt,
   or resource name), with exact/prefix/suffix/contains. It is **not** a match
   on tool-argument values. Argument-level conditions need a custom
   `CONTENT_AUTHZ` ext_proc extension, which our tool would have to supply and
   which is outside the verified boundary. Otherwise compilation fails.
4. *Permit/deny row:* add "Union semantics across all UAPs bound to the
   project and the gateway, possibly inherited ones, **and classic IAM allow
   grants of `roles/iap.egressor` (V1 model)**. Gateway authz policies
   evaluate REQUEST_AUTHZ before CONTENT_AUTHZ and CUSTOM, then DENY, then
   ALLOW."
5. *Outer boundary row:* "PAB limits egress only when its enforcement version
   is ≥2 (`iap.googleapis.com/*`). Granularity is org/folder/project, not
   tool."
6. Add row *Tool-name matching in gateway authz policies:*
   `to.operations.mcp.methods[].params` (≤10 methods, ≤10 params per policy,
   ≤4 policies per egress gateway).
7. *Administrative policy row:* add `roles/resourcemanager.projectIamAdmin`,
   `roles/networkservices.admin`, `roles/iap.admin` or
   `roles/networksecurity.admin` [CFG], and the org constraint
   `iam.managed.disableAccessPolicyBindings` off.

**§8c additions:**
- 8c.2: add "`failOpen: true` (the default is false)" and "`DRY_RUN` set by
  key presence: absent = enforced".
- New: **parallel grant path.** `roles/iap.egressor` in IAM allow policies on
  a project, registry, or MCP server (V1 model) grants egress alongside UAPs.
  The verifier must include allow policies in the reachable grant set.
- New: **implicit permission grants.** UAP rules using `role:…` or
  wildcards (`iap.googleapis.com/*.*`) grant egressViaIAP without naming it.
- New: **ingress authz is default allow.** A `CLIENT_TO_AGENT` gateway with
  no authz policy lets all requests through.
- New: **authz-policy name matching by prefix/suffix/contains** on tool
  names. This is the same over-breadth issue as 8c.3 but in authz policies,
  and it also applies with `ignoreCase`.
- New: **PAB enforcementVersion < 2** gives no egress restriction (a false
  sense of boundary).
- New: **semantic governance treated as a control.** It is LLM-based and
  non-deterministic. By default it is scoped to model-inference paths, not MCP
  tool calls. It must never be counted toward proof obligations.
- 8c.8: add "folder/org UAPs (inherited) and the 5-UAP-per-resource limit".

**§11:**
- Replace "UAPs (GA only when they contain nothing but `egressViaIAP`)" with:
  "UAPs for Agent Platform GA since 2026-08-31 (the overview still scopes GA
  to egressViaIAP-only policies). The API exists in both `v3` and `v3beta`.
  Agent Platform docs use v3beta. Terraform resources target v3."
- Add: Agent Gateway GA 2026-06-18 (Agent Runtime, Gemini Enterprise). GKE
  is Preview. Cross-cloud is Limited Preview. ALB-as-gateway is Preview.
  Agent Identity GA 2026-04-22, but its API is Preview.
- Replace "docs are inconsistent about the exact permission string" with the
  resolution in §2. Keep the principal-format inconsistency note
  (`AGENT_UNIQUE_IDENTIFIER` vs `resources/SERVICE/PATH`).
- Add limits: 100 rules/UAP, 500 principals/UAP, ≤5 UAPs per resource, ≤5
  bindings per UAP. The translator must split or reject.
- Add: Terraform coverage is complete for UAPs, bindings, PAB, gateway, authz
  extension/policy, and registry IAM. There is none for semantic governance.

## 9. Implications for language choice and formal verification

- **CEL subset is tiny and decidable.** UAP conditions are boolean
  combinations of string equality and set membership over a fixed set of
  string attributes, plus 4 booleans. Prefix/suffix/substring apply on two
  attributes (host, path). There is no arithmetic, regex, macros, or
  quantifiers. This fits SMT strings plus booleans (or even finite enumeration
  plus prefix automata). The translator should emit only this subset, and the
  verifier should parse back only this subset and reject anything else.
- **Argument-level policy is not expressible natively.** If the source
  language allows conditions on tool arguments (Cedar `context`, ALFA
  attributes), the Google target must either fail compilation or require an
  external CUSTOM extension. Our tool cannot verify that extension, so the
  proof must stop at the boundary. The IR needs a per-target capability flag
  for "argument conditions".
- **Semantics match deny-overrides plus default-deny,** the same as Cedar's
  forbid-overrides-permit. For both Cedar and XACML (`deny-overrides`) the
  mapping is direct. The complexity is in the *union* across UAPs, inherited
  UAPs, classic allow policies, and gateway authz policies (4 layers with
  different matchers), followed by an AND with PAB. The verifier must model
  the effective decision as
  `PAB_eligible ∧ ¬(any DENY) ∧ (any UAP ALLOW ∨ allow-policy egressor) ∧ authz-policy-layer(CUSTOM/DENY/ALLOW)`.
  It must also check equivalence of the generated config against the source
  policy over the finite set of registered tools.
- **Finite domain.** Registered MCP servers and tools come from Agent
  Registry and can be enumerated. Unregistered destinations are an infinite
  string domain and need string-solver reasoning (`startsWith`/`contains`).
  The verifier can check "allow rules over unregistered destinations ⊆
  intended set" with SMT string theory (decidable for this fragment).
- **Annotation attributes are untrusted inputs.** Model them as free booleans
  under adversarial assumption (8c.5).
- **Principal sets** (`attribute.container`, `platformContainer`, `*`) are
  membership predicates over the agent's resource path. Model them as
  structured strings so the verifier can prove "no agent outside X gets
  permission P".
- **Drift is feasible read-only.** List/Get access policies,
  SearchTargetPolicyBindings per project, gateway, folder, and org (walk the
  hierarchy), plus authz policies, authz extensions (failOpen, metadata
  enforcement mode), IAP allow policies on registry resources, PABs, and
  Agent Registry contents. Then normalize and diff against compiled output.
  Dry-run logs give empirical validation (would-be-denied traffic) to
  cross-check the proof.
- **Not verifiable:** semantic governance (LLM), Model Armor, custom
  extensions, downstream enforcement of 3LO user permissions and scopes, and
  gateway bypass (network topology). Report these as assumptions or
  out-of-scope, not proven.

## Sources

- [CFG] https://docs.cloud.google.com/gemini-enterprise-agent-platform/govern/policies/configure-iam-policies-uap
- [OVW] https://docs.cloud.google.com/gemini-enterprise-agent-platform/govern/policies/iam-overview-uap
- [MGR] https://docs.cloud.google.com/gemini-enterprise-agent-platform/govern/policies/manage-iam-policies-uap
- [IAMV1] https://docs.cloud.google.com/gemini-enterprise-agent-platform/govern/policies/iam-overview
- [SETUP] https://docs.cloud.google.com/gemini-enterprise-agent-platform/govern/gateways/set-up-agent-gateway
- [DEL] https://docs.cloud.google.com/gemini-enterprise-agent-platform/govern/gateways/delegate-authorization (no `#mcp-attributes` anchor exists; the MCP section is "Authorization based on MCP protocol attributes")
- [IDA] https://docs.cloud.google.com/gemini-enterprise-agent-platform/govern/identity-delegation-architecture
- [CMP] https://docs.cloud.google.com/gemini-enterprise-agent-platform/govern/compare-agent-identity-service-accounts
- [DRY] https://docs.cloud.google.com/gemini-enterprise-agent-platform/govern/policies/dry-run-report
- [SG] https://docs.cloud.google.com/gemini-enterprise-agent-platform/govern/policies/configure-semantic-governance
- [RN] https://docs.cloud.google.com/gemini-enterprise-agent-platform/release-notes
- [PID] https://docs.cloud.google.com/iam/docs/principal-identifiers
- [PT] https://docs.cloud.google.com/iam/docs/policy-types
- [PAB] https://docs.cloud.google.com/iam/docs/principal-access-boundary-policies
- [PABP] https://docs.cloud.google.com/iam/docs/pab-blocked-permissions
- [Q] https://docs.cloud.google.com/iam/quotas
- [V3B] https://docs.cloud.google.com/iam/docs/reference/rpc/google.iam.v3beta
- [V3] https://docs.cloud.google.com/iam/docs/reference/rpc/google.iam.v3
- [AZP] https://docs.cloud.google.com/load-balancing/docs/reference/network-security/rest/v1beta1/projects.locations.authzPolicies
- [SE] https://docs.cloud.google.com/service-extensions/docs/reference/rest/v1/projects.locations.authzExtensions
- [TF-LIST] https://github.com/hashicorp/terraform-provider-google/tree/main/website/docs/r
- [TF-AP] https://github.com/hashicorp/terraform-provider-google/blob/main/website/docs/r/iam_project_access_policy.html.markdown
- [TF-PB] https://github.com/hashicorp/terraform-provider-google/blob/main/website/docs/r/iam_projects_policy_binding.html.markdown
- [TF-AZ] https://github.com/hashicorp/terraform-provider-google/blob/main/website/docs/r/network_security_authz_policy.html.markdown
- [TF-AE] https://github.com/hashicorp/terraform-provider-google/blob/main/website/docs/r/network_services_authz_extension.html.markdown
- [TF-IAP] https://github.com/hashicorp/terraform-provider-google/blob/main/website/docs/r/iap_agent_registry_mcp_server_iam.html.markdown

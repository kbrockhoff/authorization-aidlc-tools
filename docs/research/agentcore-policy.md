# Research: Amazon Bedrock AgentCore Policy (as a translation target)

Research for beads task `authztools-n1f.2`. Status as of 2026-12-11.
Unless marked **UNVERIFIED**, every statement below is taken from the cited page.
Short URL prefixes:

- `DG` = `https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/`
- `API` = `https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/`

---

## 1. Availability and maturity

| Item | Finding | Source |
|---|---|---|
| Preview | Announced 2025-12-02, "in preview in all AWS Regions where AgentCore is available" | https://aws.amazon.com/about-aws/whats-new/2025/12/amazon-bedrock-agentcore-policy-evaluations-preview |
| GA | **Generally available 2026-03-03.** The announcement listed 13 Regions: us-east-1, us-east-2, us-west-2, ap-south-1, ap-northeast-2, ap-southeast-1, ap-southeast-2, ap-northeast-1, eu-central-1, eu-west-1, eu-west-2, eu-west-3, eu-north-1 | https://aws.amazon.com/about-aws/whats-new/2026/03/policy-amazon-bedrock-agentcore-generally-available |
| Current Regions | The Region table now shows "Policy in AgentCore" in every listed commercial Region (21, including us-west-1, eu-south-1, eu-south-2, ap-southeast-5, ap-south-2, ap-southeast-7, ca-central-1, sa-east-1) **and AWS GovCloud (US-West)**. It is **not** in China (Beijing, Ningxia) | `DG`agentcore-regions.html |
| Guardrails in policy | Separate GA on 2026-06-17. The Bedrock Guardrails provider runs in a subset of Regions. Third-party providers run in all commercial Regions, but not in GovCloud | https://aws.amazon.com/about-aws/whats-new/2026/06/amazon-bedrock-agentcore-policy-guardrails-generally-available ; `DG`policy-guardrails-in-policies.html |
| Temporal policies | Not available in ap-south-2, ap-southeast-5, ap-southeast-7, eu-south-1, us-west-1. The page lists no GovCloud row | `DG`policy-temporal.html |
| IAM origin identity (`principal.originIdentity`) | **Preview** ("Agent and workload identity is in preview release for AWS IAM and is subject to change") | `DG`policy-scope.html |

## 2. Enforcement semantics (the questions we had to resolve)

### 2.1 Tools without a policy, and requests no policy matches

- **ENFORCE: deny.** "A request is allowed only if some `permit` matches it. **An engine with no policies denies everything.**" Forbid wins over permit. (`DG`example-policies-action-resource.html, "How these policies combine")
- "By default, all actions are denied unless explicitly permitted." (`DG`policy-getting-started.html)
- So **the engine is always evaluated, even when no policy matches.** With nothing matching, the result is the default deny. The core-concepts page says: "For every tool invocation, the policy engine evaluates all applicable policies … The engine enforces default-deny and forbid-wins semantics automatically." (`DG`policy-core-concepts.html)
- **LOG_ONLY (engine attachment mode): everything is allowed.** "In `LOG_ONLY` mode, all policies are evaluated but not enforced, and **every tool call succeeds regardless of forbid policies**." (`DG`policy-enforcement-modes.html). The engine still computes the decision and emits telemetry, but "the Gateway takes no action." (`DG`policy-test-a-policy.html)
- **`tools/list` is filtered by policy.** "Each agent's `tools/list` response contains only the tools its principal is authorized to call" (`DG`example-policies-principal.html). A tool blocked by `forbid` "disappears from `tools/list` for every caller" (`DG`example-policies-action-resource.html). The execution-role action behind this is `PartiallyAuthorizeActions` ("Lists tools the caller is authorized to invoke") (`DG`policy-permissions.html).
- **UNVERIFIED:** whether `tools/list` is filtered when the attachment mode is `LOG_ONLY`.

### 2.2 Two independent enforcement switches (new to us)

| Layer | Field | Values | Default |
|---|---|---|---|
| Gateway → engine attachment | `policyEngineConfiguration.mode` (CreateGateway/UpdateGateway) | `ENFORCE`, `LOG_ONLY` | `ENFORCE` per `DG`policy-test-a-policy.html. The API marks the field as required (`API`API_GatewayPolicyEngineConfiguration.html). The CDK alpha construct defaults to `LOG_ONLY` (search snippet, **UNVERIFIED**) |
| Individual policy | `enforcementMode` (CreatePolicy/UpdatePolicy) | `ACTIVE`, `LOG_ONLY` | `ACTIVE` |

- "Policy engine enforcement mode takes precedence. When a policy engine is associated in LOG_ONLY mode, no policy can deny a Gateway action — not even a policy in `ACTIVE` enforcement mode." (`DG`policy-test-a-policy.html)
- A `LOG_ONLY` policy "can never change what your callers experience". The engine reports it in traces and CloudWatch metrics (`LogOnlyMatches`, `LogOnlyDecisionFlips`, `LogOnlyEvalIncomplete`). (`DG`policy-test-a-policy.html)
- **Verifier implication:** a `forbid` with `enforcementMode = LOG_ONLY` subtracts nothing. A `permit` with `LOG_ONLY` grants nothing. The effective policy set is only the `ACTIVE` policies.

### 2.3 One engine per gateway, many gateways per engine

- "each Gateway can be associated with at most one policy engine, but multiple Gateways can be associated with the same engine" (`API`API_CreatePolicyEngine.html).
- "When you create policies, they apply to every gateway which is associated with the engine, as long as the policy scope matches the request." (`DG`policy-core-concepts.html)

### 2.4 Attachment and detachment

- The attach shape is `policyEngineConfiguration: {arn, mode}` on `CreateGateway` or `UpdateGateway` (`DG`create-gateway-with-policy.html, `DG`update-gateway-with-policy.html).
- Setting `policyEngineConfiguration` to `null` "removes the policy engine entirely". **No separate action or condition key protects `mode` beyond `bedrock-agentcore:UpdateGateway`** (`DG`policy-enforcement-modes.html).
- **`UpdateGateway` replaces the whole configuration.** "Replaces the entire gateway configuration. Any optional field that you omit … is reset." (`API`API_UpdateGateway.html). An `UpdateGateway` call that omits `policyEngineConfiguration` therefore detaches the engine. This is our inference from the general statement; **UNVERIFIED by test.**
- Deleting a gateway does not delete its engine (`DG`policy-getting-started.html).

### 2.5 Failure modes that turn into deny-all or silent non-enforcement

- If the execution role lacks `AuthorizeAction`, `PartiallyAuthorizeActions` or `GetPolicyEngine`, attaching the engine to an existing gateway fails with `InternalServerException`, "and all tool invocations will be denied by default even if you have permit policies configured" (`DG`policy-permissions.html).
- A missing `GetPolicyEngine` "causes silent failures that only surface when switching to ENFORCED mode" (`DG`policy-permissions.html).
- Guardrail checks fail closed. However, if one JSONPath data path in a guardrail call does not resolve while another path does, the unresolved check "is skipped silently" (`DG`policy-guardrails-in-policies.html).
- Policy changes are eventually consistent ("within a few seconds") (`DG`policy-test-a-policy.html).

## 3. Request model (principal, action, resource, context)

### 3.1 Principal

| Gateway authorizer | Cedar principal | Data available | Source |
|---|---|---|---|
| `CUSTOM_JWT` | `AgentCore::OAuthUser::"<sub>"` | `id` attribute (= `sub`). **Every other JWT claim becomes a tag** | `DG`policy-authorization-flow.html |
| `AWS_IAM` | `AgentCore::IamEntity::"<arn>"` | `id` = caller ARN **with the session name removed**, e.g. `arn:aws:sts::<acct>:assumed-role/<role>`. **No tags.** Optional `originIdentity{subject,subjectType,issuer}` (Preview) | `DG`policy-conditions.html, `DG`example-policies-principal.html, `DG`policy-scope.html |
| `NONE`, `AUTHENTICATE_ONLY` | **UNVERIFIED.** The getting-started guide uses `NONE` with policies but does not say which principal results | `API`API_UpdateGateway.html (enum) |

**JWT claim → tag mapping** (`DG`example-policies-principal.html, quoted):

> "Every JWT claim becomes a **string** tag on the principal, whatever its type in the token. A numeric claim such as `exp` becomes the string `"1735689600"`, and a boolean becomes `"true"`. An array or object claim becomes its JSON text, so an array-valued `scope` claim becomes the string `["insurance:claim","insurance:view"]`. Compare tags with string operators, and match multi-valued claims with `like` rather than `.contains()`. A claim whose value is `null` produces no tag at all, so `hasTag` returns `false` for it."

- **Nested claims:** an object claim becomes one JSON-text string tag. You cannot address a nested path. You can only use `like` against the JSON text, which follows from the statement above.
- **Which claims become tags:** all of them, including `iss` and `exp`. `sub` becomes the entity id, not a tag (`DG`policy-authorization-flow.html example). Claim names keep their characters, e.g. `getTag("cognito:groups")` (search result citing AWS docs, **UNVERIFIED** page).
- Reading a tag that is absent "is an error that denies the request". A `hasTag` guard is the documented pattern (`DG`example-policies-principal.html).
- `like` is substring matching. "`*insurance:claim*` also matches `insurance:claim:admin`" (`DG`example-policies-principal.html).
- Custom attributes on `OAuthUser` are not allowed. Claims are available only as tags (`DG`policy-schema-constraints.html).

### 3.2 Action

- MCP target: `AgentCore::Action::"<Target>___<tool>"`. Runtime target: `"<Target>___POST:/invocations"`. HTTP proxy: `"<Target>___<METHOD>:<uri>"`. Inference targets: one action per API path (`/v1/chat/completions`, `/v1/responses`, `/v1/messages`, `GET:/v1/models`) (`DG`policy-scope.html, `DG`policy-guardrails-in-policies.html).
- **Action hierarchy:** each tool action is `in` its **target** (`action in AgentCore::Action::"<TargetName>"`). "All tool actions inherit from CallTool → Mcp hierarchy" (`DG`policy-scope.html, `DG`policy-schema-constraints.html).
- **Wildcards are not allowed in action names.** Use `action in [...]`, the target group, or `CallTool` (`DG`example-policies-action-resource.html).
- A target-scoped policy "cannot carry a condition on tool input, because the input differs per tool" (`DG`example-policies-action-resource.html).

### 3.3 Resource (stricter than plain Cedar)

| Action scope | Required resource scope |
|---|---|
| `action == …` or `action in [...]` | `resource == AgentCore::Gateway::"<arn>"` |
| bare `action` | `resource is AgentCore::Gateway` |
| any | a bare `resource` is **rejected** ("a wildcard resource was detected") |

Source: `DG`example-policies-action-resource.html, `DG`policy-scope.html.

- A bare `action` with `resource is AgentCore::Gateway` "applies to every gateway the policy engine is attached to, and to every target type on them" (`DG`example-policies-principal.html).
- `permit(principal, action in AgentCore::Action::"CallTool", resource is AgentCore::Gateway::"<arn>")` appears as a documented example (`DG`policy-scope.html).

### 3.4 Context

- Only `context.input` is available, holding the tool arguments or the request body. `context.output` is allowed only in guardrail output effects (`DG`policy-schema-constraints.html).
- Wall-clock conditions use `context.system.now`, which is mentioned in `DG`policy-temporal.html. **UNVERIFIED** against the schema-constraints page, which says `context.input` is the only context available.
- JSON Schema → Cedar type map (`DG`policy-schema-constraints.html):

  | JSON Schema | Cedar |
  |---|---|
  | `string` | String |
  | `integer` | Long |
  | `boolean` | Bool |
  | `number` | **decimal**, at most 4 places. The docs say "truncated"; a live probe shows the value is parsed as a double and **rounded half-to-even** (§3.5) |
  | `object` | Record (honours `required`) |
  | `array` | Set (order lost) |
  | `null` | a unique Entity type per null |

- An optional (non-`required`) parameter **must** be guarded with `has`. Otherwise creation fails with `unable to guarantee safety of access to optional attribute` (`DG`example-policies-action-resource.html).
- Records nest to at most 64 levels. Deeper input is rejected at runtime (`DG`example-policies-action-resource.html).
- Conditions cannot read strings inside a `Set<Record>`, e.g. chat `messages`. That needs a guardrail with a JSONPath (`DG`example-policies-action-resource.html).

### 3.5 Number conversion, measured on a live gateway (2026-12-12)

Probe and raw results: [`spikes/platform-probes/agentcore-decimal/`](../../spikes/platform-probes/agentcore-decimal/README.md) (`authztools-hl5`).

- A JSON `number` is parsed as an IEEE-754 double, then **rounded to 4
  places, half to even** (like Java's
  `new BigDecimal(double).setScale(4, HALF_EVEN)`). It is not truncated
  and not rejected.
  - `10000.00009 <= 10000.0` is denied.
  - `10000.00004999 <= 10000.0` is allowed.
  - `0.03125` becomes `0.0312`, and `0.09375` becomes `0.0938`.
- **The tool receives the unrounded value.** A permit `amount <= B`
  therefore lets calls with amounts up to `B + 0.00005` reach the tool.
- Values outside the `decimal` range fail closed ("Policy Evaluation
  Internal Failure"). So does the wrong JSON type for a `number`
  parameter ("Value does not match expected type"). Underflow becomes 0.
- **Translator rule:** emit numeric comparisons according to the leaf's
  polarity, after first pushing every `!` down to the leaves (negation
  normal form), since a negation flips the polarity. In a `permit`, under-approximate: `x <= c` becomes `q < c`,
  and `x == c` is folded to false. In a `forbid`, over-approximate:
  `x < c` becomes `q <= c`. Comparisons beyond |c| ≥ 2^39 are rejected.
  An opt-in, per-parameter "at most 4 decimal places" assumption allows
  exact comparisons. The full table is in the probe README.

## 4. Cedar features rejected or restricted

From `DG`policy-schema-constraints.html ("What You Cannot Do") and `DG`example-policies-action-resource.html:

1. Entity types outside the `AgentCore` namespace.
2. Defining new entity types.
3. Custom attributes on `OAuthUser`. Use tags.
4. Context other than `context.input`.
5. Floating point. Use `decimal("…")`, at most 4 decimal places.
6. Regular expressions. Only `like` with `*`.
7. Wildcard action names and an unconstrained `resource`.
8. Action/resource pairing rules (§3.3).
9. Reading an optional attribute without a `has` guard, which is a Cedar strict-validation error.
10. Policies whose actions are not in the schema of **any** gateway attached to the engine: `CREATE_FAILED` with "Action '…' is not defined in the schema for any associated gateway" (`DG`policy-create-update-validation.html).
11. One statement per policy resource. The getting-started guide says to split multi-statement output into separate policies (`DG`policy-getting-started.html).

**UNVERIFIED (not mentioned anywhere we read):** policy templates and `?principal`/`?resource` slots, annotations (`@id`), entity-hierarchy `in` on principals (OAuthUser has no parents), and extension types other than `decimal`, such as `ip` and `datetime`. Note that the boolean-comparison error text cites `datetime`/`duration` (`DG`example-policies-action-resource.html), so the Cedar version in use is one with `datetime`.

**Non-standard extensions (Dogwood, a superset of Cedar)** — `DG`policy-core-concepts.html, `DG`policy-guardrails-in-policies.html, `DG`policy-temporal.html:

- Condition blocks `when guardrails { … }` / `unless guardrails { … }` and `when temporal { … }`.
- Guardrail calls such as `BedrockGuardrails::ContentFilter([...],[context.input.x])["HATE"].confidenceScore.greaterThan(decimal("0.4"))`, aggregations (`maxConfidenceScore()`, `count()`, `categories()`), and third-party providers (`CheckPoint`, `Netskope`, `PromptSecurity`, `Rubrik`, `Zscaler`).
- **New effects:** `suppressOutput`, `interruptOutput`, `redactOutput`, `redactInput`. They are not authorization effects. `redactInput` "doesn't authorize the request".
- Temporal operators: `formerly within`, `since within`, `count`, `sum`. The window is at most 24h. There are at most 20 temporal policies per engine and 3 operators per policy. Temporal history is scoped to a **caller-supplied** session ID header. A new session resets `count`-based limits.
- Guardrails are **non-deterministic** ("the same content can score differently on separate calls").
- API: `PolicyDefinition` is a union of `cedar{statement}`, `policy{statement}` (Dogwood) and `policyGeneration` (`API`API_PolicyDefinition.html).

## 5. Schema: generated, not exportable

- The schema is generated from the gateways' MCP tool manifests. It is the "combined Cedar schema generated from all tools across all gateways associated with the policy engine" and is limited to 400 KB (`DG`bedrock-agentcore-limits.html).
- **No control-plane operation returns the schema.** The full operation list has no `Get…Schema` (`API`API_Operations.html). `GetPolicyEngine` returns no schema field (`API`API_GetPolicyEngine.html). A web search found no documented console or CLI export either. **Conclusion: not exportable (as documented today).**
- Workaround: AWS points to the open-source generator "for more information about detailed and nuanced use cases" (`DG`policy-schema-constraints.html).
  - Generator: https://github.com/cedar-policy/cedar-for-agents/tree/main/rust/cedar-policy-mcp-schema-generator (Apache-2.0, active Dec 2026).
  - Inputs: an MCP `tools/list` JSON plus a Cedar schema "stub" with `@mcp_principal`, `@mcp_resource`, `@mcp_context` and `@mcp_action` annotations. Python and WASM bindings exist.
  - The AgentCore stub (the `AgentCore` namespace, `OAuthUser` with `tags: String`, `IamEntity`, `Gateway`, `CallTool`/`Mcp` action groups, per-target action groups) is **not published**. Any schema we build this way is a **reconstruction and UNVERIFIED** as equivalent to AgentCore's.
- The live tool list can be read from the gateway (`tools/list`). Target definitions can be read from IaC or `GetGatewayTarget`.

## 6. Built-in validation and analysis

| Aspect | Finding | Source |
|---|---|---|
| Schema checks | Always run, against the schema of **all** gateways attached to the engine | `DG`policy-create-update-validation.html |
| Semantic checks (automated reasoning) | Overly permissive (allows all requests for a P/A/R combination), overly restrictive (denies all), ineffective (a permit that allows nothing, a forbid that denies nothing; "applies at the policy level during generation") | `DG`policy-validation-overview.html |
| Scope of analysis on create/update | "the new policy as well as its interactions with **all preexisting policies** in the policy engine" | `DG`policy-create-update-validation.html |
| Control | `validationMode`: `FAIL_ON_ANY_FINDINGS` (default) or `IGNORE_ALL_FINDINGS`. With the latter, findings do not block creation, so **any admin can bypass analysis** | `API`API_CreatePolicy.html |
| How results surface | Asynchronous: HTTP 202 `CREATING` → `ACTIVE`, or `CREATE_FAILED` with free-text `statusReasons[]` | `DG`policy-create-update-validation.html |
| Structured findings | Only for NL **policy generation**: `PolicyGenerationAsset.findings[]` with `type ∈ {VALID, INVALID, NOT_TRANSLATABLE, ALLOW_ALL, ALLOW_NONE, DENY_ALL, DENY_NONE}` | `API`API_PolicyGenerationAsset.html, `API`API_Finding.html |
| Standalone or what-if analysis API | **None.** No operation analyses a policy set without creating or updating it (`API`API_Operations.html). The `LOG_ONLY` per-policy "decision flip" metrics are the closest runtime equivalent | `DG`policy-test-a-policy.html |
| Blind spot | "Policy validation … cannot interpret a guardrail condition. A `forbid` whose only gate is a guardrail therefore looks unconditional to it" | `DG`policy-guardrails-in-policies.html |

## 7. IAM: who can change what

Source: `DG`policy-permissions.html.

- **Engine:** `CreatePolicyEngine`, `UpdatePolicyEngine`, `GetPolicyEngine`, `DeletePolicyEngine`, `ListPolicyEngines`, `ListPolicyEngineSummaries`, `GetPolicyEngineSummary`. Resource: `arn:aws:bedrock-agentcore:<r>:<a>:policy-engine/*`.
- **Policy:** `CreatePolicy`, `UpdatePolicy`, `GetPolicy`, `DeletePolicy`, `ListPolicies`, `ListPolicySummaries`, `GetPolicySummary`. Resource: `…:policy-engine/*/policy/*`.
- **NL generation:** `StartPolicyGeneration`, `GetPolicyGeneration`, `ListPolicyGenerations`, `ListPolicyGenerationAssets`. Resource: `…:policy-engine/*/policy-generation/*`.
- **Gateway:** `CreateGateway`, `UpdateGateway` (attach, detach and **mode**), `DeleteGateway`, `*GatewayTarget`, and `InvokeGateway`. **`InvokeGateway` is required to create or update policies**, because validation calls the gateway; without it the policy ends `CREATE_FAILED`.
- **Permission-only gates:** `bedrock-agentcore:ManageResourceScopedPolicy` covers policies naming specific gateway ARNs. `bedrock-agentcore:ManageAdminPolicy` covers policies with wildcards (gateway/*, i.e. `resource is AgentCore::Gateway`). These are useful for separating duties.
- **Gateway execution role (runtime):** `AuthorizeAction` and `PartiallyAuthorizeActions` on both the engine and the gateway ARNs, plus `GetPolicyEngine` on the engine. Add `bedrock:InvokeGuardrailChecks` for guardrails and `GetWorkloadAccessToken` for temporal policies.
- `iam:PassRole` with `iam:PassedToService = bedrock-agentcore.amazonaws.com`.
- Encryption: an optional CMK (`encryptionKeyArn`). The `*Summary` actions exist so that resources can still be listed while the key is unusable.

## 8. Quotas

Source: `DG`bedrock-agentcore-limits.html.

| Quota | Value | Adjustable |
|---|---|---|
| Policy engines per account per Region | 1,000 | No |
| Policies per engine | 1,000 | No |
| Max policy size | 10 KB per policy | No |
| Max total policy size per resource | 200 KB ("combined size of all policies per resource within a policy engine") | No |
| Cedar schema size | 400 KB per engine (all tools, all attached gateways) | No |
| Temporal policies per engine | 20 (counts toward the 1,000) | No |
| Temporal operators per policy | 3 | No |
| Temporal window | 24 h | No |
| Engines per gateway | 1 (`API`API_CreatePolicyEngine.html) | — |
| Gateways per engine | No limit documented (**UNVERIFIED**) | — |
| Gateways per account | 1,000 | Yes |
| Targets per gateway | 100 | Yes |
| Tools per target | 1,000 | Yes |
| Tool name length | 256 chars | Yes |
| Control-plane rates | CreatePolicy, UpdatePolicy, GetPolicy, ListPolicies: 5 TPS. CreatePolicyEngine, UpdatePolicyEngine: 1 TPS | No |
| Description length | 4,096 chars (policy and engine) | — |
| Names | Policy and engine names `[A-Za-z][A-Za-z0-9_]*`, 1–48 chars, immutable. The CreatePolicy doc says a policy name "Must be unique within the account" | `API`API_CreatePolicy.html |

## 9. IaC support

| Tool | Resources | Notes | Source |
|---|---|---|---|
| CloudFormation | `AWS::BedrockAgentCore::PolicyEngine` (Name, Description, EncryptionKeyArn, Tags), `AWS::BedrockAgentCore::Policy` (Definition{`Cedar` \| `Policy`}, Description, EnforcementMode, Name, PolicyEngineId, ValidationMode), and `AWS::BedrockAgentCore::Gateway` `PolicyEngineConfiguration` | Changing the policy `Name` or `PolicyEngineId` replaces the resource. `Definition` updates in place. `Status` and `StatusReasons` are available via GetAtt | https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-bedrockagentcore-policy.html ; …/aws-properties-bedrockagentcore-policy-policydefinition.html ; …/aws-resource-bedrockagentcore-policyengine.html |
| CDK | L1 `CfnPolicyEngine` and `CfnPolicy`. The L2 `@aws-cdk/aws-bedrock-agentcore-alpha` is experimental | | https://docs.aws.amazon.com/cdk/api/v2/docs/aws-bedrock-agentcore-alpha-readme.html |
| Terraform (hashicorp/aws, latest v6.75.0) | `aws_bedrockagentcore_policy_engine`, `aws_bedrockagentcore_policy`, and `aws_bedrockagentcore_gateway.policy_engine_configuration{arn,mode}` | **Gap in the docs on `main`:** `definition` supports only a `cedar { statement }` block (no Dogwood `policy` member) and **no `enforcement_mode` argument**. `validation_mode` is supported | https://github.com/hashicorp/terraform-provider-aws/blob/main/website/docs/r/bedrockagentcore_policy.html.markdown ; …/bedrockagentcore_policy_engine.html.markdown ; …/bedrockagentcore_gateway.html.markdown |
| AgentCore CLI | `agentcore add policy-engine / policy / gateway --policy-engine …`, `agentcore deploy`. Uses CDK underneath | | `DG`policy-getting-started.html |

---

## 10. Corrections and additions for intent.md

### §7b (mapping table): suggested edits

1. **Subject attribute / role row:** replace it with:
   > `AgentCore::OAuthUser` (id = JWT `sub`). **Every other claim becomes a String tag** (`principal.getTag("role")`). Numbers and booleans are stringified. Arrays and objects become JSON text, so only `like` can test them and nested paths cannot be addressed. Null claims produce no tag, and `hasTag` is required before `getTag`. Alternatively `AgentCore::IamEntity` (id = role ARN without the session name; no tags; optional `originIdentity`, which is Preview).
2. **Action row:** add:
   > Format depends on target type (`<T>___<tool>`, `<T>___POST:/invocations`, `<T>___<METHOD>:<uri>`). Each target is an action group (`action in AgentCore::Action::"<T>"`), under `CallTool` → `Mcp`. No wildcards in action names.
3. **Resource row:** add:
   > Specific actions require `resource == <gateway ARN>`. An unconstrained action requires `resource is AgentCore::Gateway`, which then covers **every gateway attached to the engine**. A bare `resource` is rejected. One engine per gateway, and one engine may serve many gateways.
4. **Condition row:** add:
   > JSON `number` maps to `decimal` (at most 4 decimal places; use `.lessThan(decimal(..))`, not `<`). Optional parameters need a `has` guard (a creation error otherwise). Only `context.input` is available, and set-of-record contents cannot be read.
5. **Permit/deny row:** add:
   > AgentCore also accepts Dogwood: `when guardrails`, `when temporal`, and the non-authorization effects `suppressOutput`, `interruptOutput`, `redactOutput` and `redactInput`. The source language need not support these in the MVP, but the drift reader must recognise them.
6. **Rollout safety row:** replace with:
   > Two switches. The gateway attachment `mode` (`LOG_ONLY` | `ENFORCE`) overrides everything: in `LOG_ONLY` every call succeeds. Each policy also has `enforcementMode` (`ACTIVE` | `LOG_ONLY`), and `LOG_ONLY` policies never affect the decision.
7. **Administrative policy row:** replace with:
   > IAM `bedrock-agentcore:{Create,Update,Delete}Policy[Engine]`, `UpdateGateway` (the only gate on attach, detach and mode), `InvokeGateway` (required to create policies), and the permission-only gates `ManageResourceScopedPolicy` / `ManageAdminPolicy` (wildcard-gateway policies). Execution role: `AuthorizeAction`, `PartiallyAuthorizeActions`, `GetPolicyEngine`.
8. **New row, "Discovery":**
   > `tools/list` is filtered to the tools the principal may call (`PartiallyAuthorizeActions`).

### §8b (hole classes): suggested edits

- **Item 1:** extend to:
  > …or still in `LOG_ONLY` mode…, **or with in-scope `forbid` policies whose `enforcementMode` is `LOG_ONLY`**, or an engine detached by an `UpdateGateway` call that omitted `policyEngineConfiguration` (UpdateGateway is full-replace).
- **Item 2:** reword. A fully unconstrained resource is impossible (the service rejects it). The real hazards are:
  - (a) a bare `action` with `resource is AgentCore::Gateway`, which spans every attached gateway, including gateways attached later;
  - (b) `action in AgentCore::Action::"<Target>"` or `"CallTool"`, which automatically covers tools added to the target later;
  - (c) one engine shared by several gateways.
- **Item 3:** append:
  > AgentCore's own analysis runs only on create/update. It can be skipped per policy with `IGNORE_ALL_FINDINGS`, reports only through free-text `statusReasons`, has no standalone API, and treats guardrail conditions as uninterpreted. So it is a weak cross-check. The verifier must re-check the full `ACTIVE` set itself.
- **Item 4:** extend with:
  > `like` patterns on stringified multi-valued claims that over-match (`*admin*` matches `superadmin`, and `*x:read*` matches `x:read:all`); IAM `principal.id like "*:<acct>:*"` patterns; reliance on claims such as `scope` or `role` without pinning `iss`. All claims, including `iss`, are tags, so policies can and should check `getTag("iss")`.
- **New item 9: non-deterministic or session-scoped conditions.**
  > Guardrail-gated `permit` rules are probabilistic. A guardrail JSONPath that does not resolve is skipped silently when another path resolves. Temporal rate limits reset with a new caller-chosen session ID. The verifier must treat guardrail and temporal predicates as unconstrained (either value possible).
- **New item 10: execution-role mis-configuration.**
  > A missing `GetPolicyEngine` causes silent failure in `LOG_ONLY`. This is an availability issue (fail-closed in ENFORCE), but it hides policy test results. It is lower priority than a hole.
- **Item 8 (drift):** add:
  > …including per-policy `enforcementMode` flips and `validationMode` overrides. Terraform cannot express `enforcementMode` or Dogwood definitions, so a Terraform-managed estate will drift when anyone uses those features.

### §11 (constraints): suggested edits

- Replace "GA/preview status and regional availability must be confirmed" with:
  > Policy in AgentCore is **GA since 2026-03-03**. It is available in all commercial Regions in the AgentCore table plus GovCloud (US-West), and not in China. Temporal policies and Bedrock Guardrails have narrower Region lists. IAM origin identity is Preview.
- Replace "policies can be checked against the engine's generated schema" with:
  > **The generated schema is not retrievable through any API.** The tool reconstructs it from the tool definitions with `cedar-policy-mcp-schema-generator` and an AgentCore stub we maintain. We validate the reconstruction by round-tripping policies through `CreatePolicy` in a sandbox engine.
- Add the quotas:
  > 1,000 policies per engine; 10 KB per policy; 200 KB total per resource; 400 KB schema per engine; 1,000 engines per Region; one engine per gateway; names unique per account. The translator must split and size output to fit, and refuse output that does not fit.
- Add:
  > Policy creation is asynchronous (202 then poll). Apply pipelines must wait for `ACTIVE` and fail on `CREATE_FAILED`.
- Add:
  > IaC: CloudFormation supports everything. Terraform (aws provider v6.75) lacks `enforcement_mode` and Dogwood definitions. The translator's IaC emitter must target CloudFormation/CDK for those, or emit Cedar-only ACTIVE policies.
- Add:
  > The resource-specificity rule means gateway ARNs must be known at compile time, i.e. after the gateway exists. This orders the deploy: gateway first, then policies.

---

## 11. Implications for language choice and formal verification

1. **Cedar as the source language is close to an identity transform, but not quite.** The translator still has to:
   - rewrite into the `AgentCore` namespace and `<Target>___<tool>` action ids;
   - bind ARNs and enforce the action/resource pairing rule;
   - insert `has` guards for optional parameters;
   - map `number` to `decimal` and rewrite `<` to `.lessThan(decimal(..))`;
   - turn claim-attribute access into `hasTag`/`getTag` on **String-typed** tags;
   - emit one statement per policy resource.

   An XACML/ALFA source needs all of this *plus* a semantic translator. This is a further point for Cedar in ADR-0001.
2. **The IR must model claims as untyped strings.** The source-level "role ∈ {a,b}" or "groups contains x" over an array claim cannot be expressed exactly. It becomes a `like` over JSON text, which over-approximates. The verifier must analyse the **emitted** `like` patterns, not the source intent, or prove that the patterns are delimiter-anchored (e.g. `*"x"*` with the quotes).
3. **Offline Cedar analysis is feasible, but on a reconstructed schema.** Because the schema cannot be exported, run Cedar's validator and symbolic analysis (Cedar `symcc`/Lean-backed analysis, or cvc5 via the Cedar analysis tooling) against a schema produced by `cedar-policy-mcp-schema-generator` with a hand-maintained AgentCore stub. Treat equivalence as a tested assumption: keep a conformance suite in which policies that our validator accepts or rejects must be accepted or rejected the same way by `CreatePolicy` (`IGNORE_ALL_FINDINGS` for schema-only checks).
   - **UNVERIFIED:** whether Cedar's symbolic compiler supports entity tags (`hasTag`/`getTag`). Check this before relying on it.
4. **Dogwood is analysable via lowering.** *(Superseded by [dogwood.md](dogwood.md) and the Dogwood spike, 2026-12-12: lowering and SymCC analysis confirmed. The output effects are AgentCore-only, not part of the Dogwood reference language.)* The Dogwood reference implementation (https://github.com/dogwood-policy/dogwood, Apache-2.0, v1.2.1, Dec 2026) states that policies "lower to standard Cedar", with temporal conditions replaced by `context.*` slots. It ships a `dogwood validate/lower` CLI and a Lean 4 spec. If we lower Dogwood and leave the guardrail and temporal slots as free booleans, ordinary Cedar analysis gives a **sound over-approximation** of permissions. The output effects (`suppressOutput`, …) sit outside Cedar's permit/forbid semantics and must be excluded from the "who can call what" analysis.
   - **UNVERIFIED:** whether the lowering of guardrail calls matches AgentCore's interpretation.
5. **AgentCore's analysis is complementary, not authoritative.** It is per-engine, runs only on write, can be bypassed, and is free-text. Our verifier owns the proofs. The AgentCore result is a secondary signal recorded at apply time (the `statusReasons` text).
6. **Effective-policy computation must include deployment state, not just policy text.** The live decision is a function of:
   - the gateway attachment (engine ARN, or none);
   - the attachment `mode`;
   - the per-policy `enforcementMode`;
   - the set of gateways sharing the engine;
   - the live tool list.

   The verifier's model of "the deployed policy" is: `ACTIVE` policies of the attached engine, evaluated only if mode = `ENFORCE`, else allow-all.
7. **The Google target (CEL) is unaffected by these findings.** Cedar's advantage applies only to the AgentCore leg. The `like`-over-JSON-text quirk is an AgentCore-specific lowering, and it should not leak into the IR.

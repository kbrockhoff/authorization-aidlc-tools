# Guide: Setting Up a Policy Repository

This guide is for teams that want to keep the authorization policy for
their system in a Git repository, check it with `authztools` on every
change, and deploy it to Lake Formation, AgentCore, Google Agent Gateway
or Ory Keto from GitHub Actions.

> **Status.** Sections 1 to 5 and 8 work today with the `authztools` CLI.
> The reusable workflows in section 6 are specified in
> [shared-workflows.md](../design/shared-workflows.md) and being built
> under beads epic `authztools-1bp`. Until they ship, the inputs shown
> here may still change. Each workflow issue updates this guide when it
> lands. `examples/policy-repo/` (issue `authztools-1bp.21`) will be a
> copy-ready template.

## 1. What you will have

- One Cedar policy that is the source of truth for who can do what on
  your data and agent tools.
- A pull request check that lints the policy, **proves** your invariants
  (for example "PII columns are readable only with `pii_access`") and
  proves that each target's generated configuration grants nothing the
  policy denies.
- An access diff on every pull request: who gains or loses which
  actions on which resources.
- On merge, a signed audit report, then a deployment that waits for an
  approver.
- A nightly drift check that opens an issue when someone changes
  permissions outside the pipeline.

## 2. Repository layout

```
.
├── authztools.yaml              # what to verify and which targets to translate (§4)
├── policy/
│   ├── schema.cedarschema       # entity types, attributes, actions
│   ├── policies.cedar           # the policy: permit and forbid rules, each with @id
│   ├── policies.dw              # optional: Dogwood temporal rules (agent plane)
│   └── rebac.yaml               # optional: ReBAC rewrites (Keto)
├── data/
│   ├── entities.json            # snapshot of principals, resources and relationships
│   └── lf-account-state.yaml    # optional: Lake Formation account facts (§5.1)
├── invariants/
│   ├── invariants.yaml          # properties that must always hold (§3.3)
│   └── envelopes/*.cedar        # the "at most this much access" side of each invariant
├── temporal/bounded.yaml        # optional: rate, budget and prerequisite properties
├── targets/
│   ├── lakeformation.yaml
│   ├── agentcore.yaml
│   ├── google.yaml
│   └── keto.yml                 # the deployed Keto config, if you use Keto
├── compliance/soc2.yaml         # optional: map evidence to framework controls
├── .github/
│   ├── workflows/authz.yml      # calls the shared workflows (§6)
│   └── CODEOWNERS
└── AGENTS.md                    # instructions for AI coding agents (§8.8)
```

Paths are free: `authztools.yaml` names every file, relative to itself.

## 3. Writing the policy

### 3.1 Schema

Declare every entity type your rules talk about, and every attribute
with its type. Strict validation is on: a rule that reads an undeclared
attribute fails lint (`L0`). Attributes that a target turns into tags or
filters need finite values:

- **Ranked levels** (classification, clearance) are `Long` with a range
  you declare to lint (`lint.ranks`, §4). Values outside the range are
  errors (`L2`, `L4`).
- **Enumerations** (region, domain) are `String`, with the allowed
  values listed in the target config.

### 3.2 Rules

```cedar
@id("P3")
forbid (principal, action == Action::"read", resource is Column)
when { resource.pii && !principal.pii_access };
```

- Every rule has a unique `@id`. Findings, the audit report and every
  generated grant point back to it (`L1`).
- Prefer explicit actions. `permit (principal, action, resource)` or
  `action in ActionGroup` also covers actions added later (`L3`).
- Put exceptions in `forbid` rules. Forbid always wins, on every target.
- Agent tools are actions named `<target>___<tool>`, grouped in an
  action group (for example `crm`) that the target config names as
  `tool_group`.
- Rules that depend on history (rate limits, budgets) go in a `.dw`
  file as Dogwood `when temporal { ... }` blocks. Run
  `authztools lint dogwood` on them. A temporal **forbid** is defence in
  depth only: the caller picks the session id, and a new session starts
  with no history ([ADR-0002](../adr/0002-target-gaps-and-ownership.md)).

### 3.3 Invariants

An invariant is a property that must hold for **every** principal,
resource and attribute value, not only the ones in your snapshot. Write
it as a query plus, for `implies`, an envelope: a small policy that says
"at most this much access".

```yaml
# invariants/invariants.yaml
invariants:
  - id: I1
    title: PII confidentiality
    checks:
      - query: implies              # policy allows ⊆ envelope allows
        envelope: envelopes/I1_pii.cedar
        where: {actions: [read], resources: [Column]}
  - id: I4
    title: No destructive agent actions, including tools added later
    checks:
      - query: always-denies
        where:
          - {action_groups: [Destructive], resources: [Gateway]}
          - {actions_matching: "crm___future*", resources: [Gateway]}
```

```cedar
// invariants/envelopes/I1_pii.cedar
@id("I1")
permit (principal, action, resource)
when { !resource.pii || principal.pii_access };
```

Query kinds: `implies`, `equivalent`, `disjoint` (with an envelope) and
`always-denies`. Start with your three or four most important "never"
statements. When one fails, the report gives a concrete request that
breaks it, and `authztools explain` replays it (§8.3).

### 3.4 Entity snapshot

`entities.json` is the Cedar entities JSON for your principals,
resources and their relationships. Proofs do not depend on it, but
these steps do:

- Lake Formation tag assignments and Google role classes are generated
  from it;
- Keto tuples are generated from it;
- lint checks every resource is tagged (`L4`).

Generate it from your sources of truth (IdP groups, the Glue catalog,
your application's relationships) with a script you own. Commit it, so
every change to it is reviewed like a policy change (§8.2).

## 4. `authztools.yaml`

```yaml
schema: policy/schema.cedarschema
policies: policy/policies.cedar
entities: data/entities.json
invariants: invariants/invariants.yaml
hygiene: true                     # also report dead, erroring and redundant rules

targets:                          # one entry per deployment; the id is your choice
  aws-lf:
    kind: lakeformation
    config: targets/lakeformation.yaml
    account_state: data/lf-account-state.yaml   # optional (§5.1)
  aws-agentcore:
    kind: agentcore
    config: targets/agentcore.yaml
  gcp-agent-gateway:
    kind: google
    config: targets/google.yaml
    required_assurance: exhaustive              # default: proof

acknowledged: [A2.sales]          # untranslatable rules you accept as gaps (by @id)

lint:
  ranks: {classification: [0, 2], clearance: [0, 2]}
  # tool_group defaults to the AgentCore target's

temporal:                         # optional: Dogwood trace properties
  policies: policy/policies.dw
  properties: temporal/bounded.yaml

compliance: compliance/soc2.yaml  # optional

signing:                          # optional; the default on CI is keyless
  key: awskms:///alias/authz-report-signing
```

Notes:

- **`required_assurance`** is the weakest result you accept for a
  target's soundness check: `proof`, `exhaustive` or `tested`. A target
  that reaches less fails the verdict. Google's soundness check is
  exhaustive today, so use `exhaustive` there or accept a failing
  verdict.
- **`acknowledged`** lists rules a target cannot enforce, which you
  accept. They are still folded fail closed (the target denies), and
  the report still lists them. Without the entry the verdict fails.
- **Keto** (`kind: keto`) needs the report's source to be the Zanzibar
  encoding of §5.4. In practice, a Keto repository has its own
  `authztools.yaml`.

Run it locally:

```bash
authztools report --config authztools.yaml --out out/audit
open out/audit/report.html
```

Exit code 0 means every property passed, 1 means the verdict failed,
and 2 means the run was refused (bad input or toolchain mismatch).

## 5. Target configuration

Each target has its own YAML. Start from the reference copies in
[`tests/fixtures/reference/`](../../tests/fixtures/reference/).

### 5.1 AWS Lake Formation (`kind: lakeformation`)

```yaml
catalog_id: "111122223333"
principal_type: User
role_arn: "arn:aws:iam::111122223333:role/{id}"   # principal id -> IAM role
permissions:                 # source action -> LF permissions
  read: [SELECT]
  describe: [DESCRIBE]
  write: [INSERT, DELETE]
tags:                        # LF-Tag key -> the attribute it carries
  domain: {level: database, attribute: domain}
  classification:
    level: table
    attribute: classification
    values: {public: 0, internal: 1, confidential: 2}
  pii: {level: column, attribute: pii, default: false}
row_filter:                  # data cells filters
  attribute: region
  column: row_region_column
admins:
  - arn:aws:iam::111122223333:role/policy_deployer
```

- The translator writes `lf-plan.json`, Terraform
  (`terraform/main.tf.json`), CloudFormation and
  `revoke-iam-allowed-principals.sh`. Choose Terraform or CloudFormation
  in the workflow (`iac`).
- **Account state.** Grants are not the only way into the data. If
  `IAMAllowedPrincipals` is still on, or a role can read the S3
  location directly, Lake Formation is bypassed. Give these facts to the
  proof so it can find them:

  ```yaml
  # data/lf-account-state.yaml
  iam_allowed_principals: []      # databases where "use only IAM access control" is still on
  s3_access: {}                   # role -> databases whose S3 location it can read directly
  ```

  The workflow collects this file from the live account
  (`authztools-1bp.5`). Until then, maintain it by hand.
- **Never destroy the data lake settings.** Deleting them removes every
  admin. The emitted Terraform uses `prevent_destroy` and the
  CloudFormation uses `DeletionPolicy: Retain`.
- **Users in a shared role.** When many people assume one IAM role and
  their attributes arrive as IdP session tags, declare the role as an
  entity type (`entity User in [Role]`) and add:

  ```yaml
  role_type: Role                                   # role_arn's {id} is now the Role id
  session_tags:                                     # every User attribute a data rule reads
    department: {source: "saml:https://idp.example.com/metadata"}
    clearance: {source: "saml:https://idp.example.com/metadata"}
  ```

  - The snapshot lists the roles; users appear only as fixtures.
  - Access is granted to a role only where it holds for every session-tag
    value; access that depends on a tag is reported as a gap and not
    granted.
  - Each tag's `source` is the IdP that asserts it. The role's trust
    policy must let only that IdP set those keys (`sts:TagSession`). A
    user who can set their own tag chooses their own access. Lint L8
    fails on a rule that reads an undeclared tag.
- **Lakehouse accounts.** If `terraform-aws-lakehouse` manages the
  account, do not deploy this target there: the module owns every Lake
  Formation resource
  ([ADR-0004](../adr/0004-lakehouse-policy-authority.md)). Use a
  `lakehouse-abac` target instead (§5.5).

### 5.2 Amazon Bedrock AgentCore Policy (`kind: agentcore`)

```yaml
gateway_arn: arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw
principal_type: User
tool_group: crm
sentinels:                   # tool names that do not exist yet: proved denied, never emitted
  - crm___future_tool
  - crm___future_destructive_tool
claims:                      # how your IdP carries each User attribute as a JWT claim
  role: string
  pii_access: bool
  clearance: {kind: rank, values: [0, 1, 2]}
  regions: set
```

- Every principal attribute your agent rules read must be a JWT claim,
  and `claims` must say how it is encoded. AgentCore turns every claim
  into a string tag.
- **Numbers in tool arguments** are rounded to 4 decimal places before
  Cedar sees them, but the tool gets the unrounded value. Run
  `authztools lint agentcore-bounds` and keep bounds rounding-safe.
- **Rollout.** The first deployment attaches the policy engine in
  `LOG_ONLY`: decisions are logged, not enforced. Promote to `ENFORCE`
  with the `promote` operation once the logs show what you expect
  (§8.6).

### 5.3 Google Agent Gateway (`kind: google`)

```yaml
mode: accept                 # or role-class (below)
parent: projects/123
binding_target: //networkservices.googleapis.com/projects/123/locations/us-central1/agentGateways/egress-gw
all_agents: principalSet://agents.global.org-123456789012.system.id.goog/*
default_identity: principal://agents.global.org-123456789012.system.id.goog/resources/aiplatform/projects/123/locations/us-central1/reasoningEngines/crm-assistant
mcp_server: crm
tool_group: crm
tool_prefix: crm___
annotations: {Destructive: destructive_hint, ReadOnly: read_only_hint}
```

- Google's gateway sees the **agent identity**, not the end user, and
  cannot read tool arguments. Rules that depend on either are not
  translated: the tool is denied on Google, and the rule is listed as
  untranslatable. Accept each one in `acknowledged` (§4), or…
- …use `mode: role-class`. It gives each role class (for example sales
  and finance) its own agent identity, and grants each identity only its
  tools. That recovers end-user role rules, but not argument bounds. The
  mapping from role class to identity becomes an assumption in the
  report:

  ```yaml
  role_classes:
    sales:   {identity: principal://…/reasoningEngines/crm-assistant-sales,   members: [sales_analyst_us]}
    finance: {identity: principal://…/reasoningEngines/crm-assistant-finance, members: [finance_analyst]}
  ```
- **Rollout.** New policies deploy in `DRY_RUN`; `promote` sets
  `ENFORCED`.

### 5.4 Ory Keto

Keto uses a Zanzibar-style encoding of the policy (`Userset` entities
for `object#relation`); see the [README](../../README.md#translate-a-rebac-policy-to-ory-keto)
and [`tests/fixtures/rebac/`](../../tests/fixtures/rebac/), which has a
complete `authztools.yaml`. Name the **deployed** `keto.yml` as the
target's config:

```yaml
targets:
  app-keto:
    kind: keto
    config: targets/keto.yml
    # accept: [KETO-WRITE-EXPOSED]   # only if a network control restricts the write API
acknowledged: [R5.purge]             # rules reading request context are folded fail closed
```

The report checks three things in it, and each failure is an error
finding:

- strict mode is on;
- `max_read_depth` is at least what the translation needs;
- the write API is bound to loopback.

`authztools keto check-config --schema … --policies … --entities …
--config targets/keto.yml` runs the same checks on their own. It needs
the source, because the required read depth comes from the translation. The tool owns every tuple. Applications must not write tuples:
drift reports them as excess grants.

### 5.5 terraform-aws-lakehouse tenant (`kind: lakehouse-abac`)

For accounts managed by `terraform-aws-lakehouse`. The target writes no
Lake Formation resources: it generates the tenant's `attribute_mappings`
as `tenants/<tenant>.abac.auto.tfvars.json`
([ADR-0004](../adr/0004-lakehouse-policy-authority.md)). Start from
[`tests/fixtures/lakehouse/lakehouse.yaml`](../../tests/fixtures/lakehouse/lakehouse.yaml).

- `labels` binds the lakehouse labels (`domain`, `sensitivity`,
  `regulation:<name>`) to resource attributes. `sensitivity` is required.
- Bind `tenant` and `zone` too, when the catalog carries them
  ([example](../../tests/fixtures/lakehouse-tenants/lakehouse.yaml)). Write
  rules within a tenant, never across: do not compare a principal
  attribute with the resource's tenant or zone (lint L10). The report
  then proves `TENANT.<target>`, "never cross-tenant", on the generated
  mappings.
- `session_tags` gives, per user attribute, the tag key, the IdP that
  asserts it (`source`, also the mapping's `trusted_tag_sources`), the
  label it drives, and how IdP values encode Cedar values.
- Session tags are single strings, so `values` fixes an encoding per
  attribute type ([example](../../tests/fixtures/lakehouse-encodings/lakehouse.yaml)):

  | Cedar type | `values` | Example |
  |---|---|---|
  | enum entity | tag value -> enum id; default: the ids themselves | `Marketing: marketing` |
  | `String` | tag value -> string (required) | `Senior: senior` |
  | `Long` rank | tag value -> integer, or a `sensitivity` name; default when the tag drives `sensitivity`: the sensitivity names | `Top: confidential`, `L1: 1` |
  | `Set` of enums or strings | tag value -> list of members: a closed set of tag values, each standing for a whole set | `SalesMarketing: [sales, marketing]` |

  Write ranks as `resource.classification <= principal.clearance`: the
  translator then maps `internal` to `[public, internal]` (the downward
  closure). Records, decimals, IP addresses and sets of other types have
  no encoding: the target refuses them and lint L9 fails a rule that
  reads one. One tag key per set member (`Domain_sales=true`) is not
  offered, because the lakehouse module refuses several keys driving one
  label (004 FR-004). Keep the closed values few: each is decided
  separately.
- A rule that needs two session tags at once (department **and** level)
  becomes one mapping with `require_session_tags`, under `native_grant`.
  Under `attribute_role` it is reported and not granted. Keep the number
  of tag values small: each combination is decided separately (at most 64
  per rule).
- A session tag without `drives` is condition-only: it never drives a
  label and only appears in `require_session_tags`. Use it for gates such
  as `employment` in "contractors never read confidential data".
- Some rules cannot become mappings and are folded closed: row filters
  such as regional rows, gates on attributes that are not session tags
  (`pii_access`), and writes. List them in `acknowledged`
  once you accept the lost access; until then the verdict fails. Keep
  tables with row filters apart with a regulation label (presence of
  the filter column), so they do not block every other table's reads.
- The report lists the tfvars file as an attested subject. Never edit it
  by hand: copy it from a signed release-profile bundle into the lakehouse
  repository, and let the lakehouse deployment pipeline verify it before
  `terraform plan` (§5.5.1).
- The module must accept the generated variable (default
  `abac_attribute_mappings`, set `variable` to change it), merge it
  into the tenant's mappings, and AND `require_session_tags` into the
  mapping's grant condition.
- Set `account_state:` to the file `authztools lakehouse account-state`
  writes from the module's `tenants` input and `attribute_mappings`
  output. I6 then proves the tenant's static personas, row filters and
  mappings made elsewhere together with the generated mappings: Lake
  Formation adds every grant together. Without it, the report assumes no
  other grant reaches the tenant's data (`T-LH-ACCOUNT`). Regenerate it
  whenever the tenant definition changes. `describe_action` names the
  source action that DESCRIBE stands for (default `describe`), so
  metadata personas are proved for it alone.
- Set `desired:` to the `desired.json` the module renders into the
  reconciler package (`native_grant`). The report checks it carries
  exactly the proved mappings and attests it; the lakehouse pipeline
  verifies it before packaging the reconciler. The report also proves the
  reconciler's grant algorithm against the model (`RECON.<target>`,
  [design](../design/lakehouse-reconciler-proof.md)).
- The nightly drift check runs `authztools lakehouse drift` on
  `ListPermissions` output for the tenant's resources. A marked grant is
  owned only if it goes to `<account>:IAMPrincipals` (the reconciler's
  grantee), with SELECT or DESCRIBE and no grant option, and its
  condition is what the reconciler writes for one of the tenant's native
  mappings. An unmarked grant is declared only for a persona or platform
  principal of the account state, within the persona's permissions.
  Anything else fails open. The tables a grant covers are not compared
  (that needs the live table tags).

#### 5.5.1 The lakehouse deployment pipeline (consumer side)

The policy repository proves and signs; the lakehouse repository deploys.
Hand the tfvars file over through a signed bundle, never by hand:

1. The policy repository's push to `main` produces a release-profile
   bundle (`authztools report --profile release`), signed keylessly by
   `authz-check.yml`. Its subjects include
   `plans/<target>/tenants/<tenant>.abac.auto.tfvars.json`.
2. A pull request to the lakehouse repository copies that file to
   `tenants/<tenant>.abac.auto.tfvars.json` and records the bundle (an
   artifact or release asset of the policy repository's run).
3. The lakehouse deployment workflow verifies, **before `terraform plan`**,
   that the signature is the policy repository's and that the committed
   file is byte-identical to the attested one:

   ```yaml
   - uses: kbrockhoff/authorization-aidlc-tools/.github/actions/setup-authztools@<sha> # vX.Y.Z
   - run: >
       authztools attestation verify --bundle authz-bundle/
       --certificate-identity-regexp '^https://github\.com/kbrockhoff/authorization-aidlc-tools/\.github/workflows/authz-check\.yml@refs/tags/v'
       --certificate-oidc-issuer https://token.actions.githubusercontent.com
       --certificate-github-workflow-repository my-org/authz-policy
       --certificate-github-workflow-ref refs/heads/main
       --deployed tenants/sales.abac.auto.tfvars.json
   - run: terraform plan -out tfplan
   ```

   `--deployed` finds the subject by path suffix and fails (exit 1) on a
   file that was edited, is stale, or comes from another run. Verify
   every tenant's file the plan reads (one `--deployed` per file).

   Terraform does not load `tenants/*.abac.auto.tfvars.json` by itself: it
   auto-loads `*.auto.tfvars.json` only from the root directory, and does
   not merge one variable across files. The root module loads them, as the
   module's README ("Generated Mappings") shows, so `terraform plan` reads
   exactly the files verified above:

   ```hcl
   locals {
     abac_files = fileset("${path.root}/tenants", "*.abac.auto.tfvars.json")
     abac_attribute_mappings = merge([
       for f in local.abac_files : jsondecode(file("${path.root}/tenants/${f}")).abac_attribute_mappings
     ]...)
   }

   module "lakehouse" {
     # ...
     abac_attribute_mappings = local.abac_attribute_mappings
   }
   ```

   A standalone tenant pipeline passes its one file to `modules/tenant`
   with `terraform plan -var-file=tenants/<tenant>.abac.auto.tfvars.json`.
   Do not pass one `-var-file` per tenant to the root module: a later file
   replaces the earlier `abac_attribute_mappings` instead of merging.
4. Under `native_grant`, once the module has rendered the reconciler's
   `desired.json`, check it too:
   `authztools lakehouse check-desired --plan authz-bundle/plans/<target>
   --desired <rendered desired.json> [--account-state <account state>]`
   (exit 1 on an unproved plan, or an unproved, missing or changed
   mapping). Pass the account state the plan was proved with whenever the
   tenant has `native_grant` mappings outside the plan (hand-written
   `attribute_mappings`): without it they count as unproved.

A key-signed bundle works the same with `--key cosign.pub` instead of the
certificate checks.

## 6. Continuous integration

### 6.1 One-time setup

**GitHub environments.** Create one environment per deployment, for
example `prod-data` and `prod-agents`:

- **Required reviewers**: the security or governance owners. They see
  the access diff and approve the deployment.
- **Deployment branches**: `main` only.
- **Environment secrets**: the apply role or service account
  (`AUTHZ_APPLY_ROLE_ARN` for AWS, `AUTHZ_APPLY_SERVICE_ACCOUNT` for
  Google).

**AWS roles** (Lake Formation and AgentCore). Add GitHub as an OIDC
provider in the account (`token.actions.githubusercontent.com`, audience
`sts.amazonaws.com`) and create two roles per target:

| Role | Trust `sub` condition | Permissions |
|---|---|---|
| plan (read-only) | `repo:<org>/<repo>:*` | read Lake Formation settings, permissions, LF-Tags and data cells filters; read Glue catalog; read IAM and S3 bucket policies for the bypass check; read the Terraform state. For AgentCore: get and list policies, the policy engine and the gateway |
| apply | `repo:<org>/<repo>:environment:<env>` | the plan permissions, plus writing exactly the resources the target manages. The account's data lake admin role for Lake Formation |

```json
{
  "Effect": "Allow",
  "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
  "Action": "sts:AssumeRoleWithWebIdentity",
  "Condition": {
    "StringEquals": {
      "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
      "token.actions.githubusercontent.com:sub": "repo:my-org/authz-policy:environment:prod-data"
    }
  }
}
```

Minimal permission policies for each role will ship with the workflow
issues (`authztools-1bp.7`, `.12`). Optional hardening: customise the
repository's OIDC subject claim to include `job_workflow_ref`, so only
the shared workflow can assume the role.

**Google service accounts.** Create a Workload Identity pool and
provider for GitHub, and two service accounts:

- **plan:** IAM policy and binding viewer, Agent Registry viewer;
- **apply:** `roles/iam.accessPolicyAdmin` plus binding admin on the
  gateway's project.

Allow the GitHub principal for your repository (and, for apply, the
environment) to impersonate each one. The organisation constraint
`iam.managed.disableAccessPolicyBinding` must be off. The Agent
Platform pages spell it with a trailing s.

**Keto.** The write API must not be reachable from outside. Register a
self-hosted runner, with a label such as `keto-apply`, that reaches
`write-url` itself. Put it on the Keto host or in its pod network, or
keep a port-forward running on that runner. The reusable workflow cannot
run a step of yours before apply.

### 6.2 The caller workflow

```yaml
# .github/workflows/authz.yml
name: Authorization policy

on:
  pull_request:
  push: {branches: [main]}
  schedule: [{cron: "23 5 * * *"}]          # nightly drift check
  workflow_dispatch:
    inputs:
      operation:
        type: choice
        options: [plan, apply, drift, promote]
        default: plan

permissions: {contents: read}

jobs:
  lakeformation:
    uses: kbrockhoff/authorization-aidlc-tools/.github/workflows/authz-lakeformation.yml@<sha> # vX.Y.Z
    permissions: {contents: read, id-token: write, pull-requests: write, security-events: write, issues: write}
    with:
      config: authztools.yaml
      target: aws-lf
      environment: prod-data
      operation: ${{ inputs.operation || 'auto' }}
      iac: terraform
      terraform-backend-config: targets/backend.hcl
      aws-region: us-east-1
    secrets:
      plan-role-arn: ${{ secrets.AUTHZ_LF_PLAN_ROLE_ARN }}

  agentcore:
    uses: kbrockhoff/authorization-aidlc-tools/.github/workflows/authz-agentcore.yml@<sha> # vX.Y.Z
    permissions: {contents: read, id-token: write, pull-requests: write, security-events: write, issues: write}
    with:
      config: authztools.yaml
      target: aws-agentcore
      environment: prod-agents
      operation: ${{ inputs.operation || 'auto' }}
      aws-region: us-east-1
    secrets:
      plan-role-arn: ${{ secrets.AUTHZ_AGENTCORE_PLAN_ROLE_ARN }}

  google:
    uses: kbrockhoff/authorization-aidlc-tools/.github/workflows/authz-google.yml@<sha> # vX.Y.Z
    permissions: {contents: read, id-token: write, pull-requests: write, security-events: write, issues: write}
    with:
      config: authztools.yaml
      target: gcp-agent-gateway
      environment: prod-agents-gcp
      operation: ${{ inputs.operation || 'auto' }}
      workload-identity-provider: projects/123/locations/global/workloadIdentityPools/github/providers/github
    secrets:
      plan-service-account: ${{ secrets.AUTHZ_GOOGLE_PLAN_SA }}

  keto:                                     # available now (authztools-1bp.19)
    uses: kbrockhoff/authorization-aidlc-tools/.github/workflows/authz-keto.yml@<sha> # vX.Y.Z
    permissions: {contents: read, id-token: write, security-events: write, pull-requests: write, issues: write}
    with:
      config: authztools.yaml                 # Cedar ReBAC source + a `kind: keto` target (§5.4)
      target: app-keto
      environment: prod-app
      operation: ${{ inputs.operation || 'auto' }}
      read-url: http://keto.internal:4466
      write-url: http://127.0.0.1:4467       # as the apply runner reaches it
      exposed-urls: https://keto.example.com  # client-facing: the write API must not answer here
      runs-on: '["self-hosted", "keto-read"]'        # check, plan, drift: must reach read-url
      apply-runs-on: '["self-hosted", "keto-apply"]' # apply: must reach the loopback write API
```

Keep only the jobs for the targets you deploy. A repository with no
deployment yet can call `authz-check.yml` alone to get the checks and
the signed report. That workflow is available now:

```yaml
jobs:
  authz-check:
    uses: kbrockhoff/authorization-aidlc-tools/.github/workflows/authz-check.yml@<sha> # vX.Y.Z
    permissions: {contents: read, id-token: write, security-events: write}
    with:
      config: authztools.yaml
      dogwood-policies: policy/policies.dw   # optional: lint temporal rules first
      # sarif: false                         # without security-events write
      # sign: false                          # keep signatures out of the public Rekor log
      # verify-key: cosign.pub               # when authztools.yaml signs with signing.key
```

It runs the same `authztools report` as §4, uploads the bundle as the
`authz-bundle` artifact, sends `findings.sarif` to code scanning, and
writes the verdict and any `explain` commands to the job summary.

On a push to the default branch, it signs the bundle and verifies the
signature. The signer must be this workflow, and the GitHub claims must
name your repository and branch. A failed verdict fails the job only
after the bundle has been uploaded.

The outputs `verdict`, `report-sha256` and `signed` are available to
later jobs.

What runs when:

| Event | Jobs | Cloud access |
|---|---|---|
| pull request | check, plan; sticky comment with the access diff | read-only |
| push to `main` | check (signed report), plan, then apply after approval | read-only, then apply role |
| nightly schedule | drift; opens or updates an `authz-drift` issue | read-only |
| manual `promote` | check, plan, apply with the enforcing mode, after approval | apply role |

### 6.3 Protect the repository

- **Ruleset on `main`:** pull request required, one approval, required
  status checks `check` and `plan` for each target, no force push.
- **CODEOWNERS:** the policy owners for `policy/`, `invariants/` and
  `authztools.yaml`; the platform owners for `targets/`; both for
  `.github/`.
- **Dependabot or Renovate** for the workflow SHA pins, so upgrades
  arrive as pull requests that run the full check.

## 7. Keeping the snapshot current

Tag assignments, role classes and Keto tuples are generated from
`entities.json`. If it is stale, the deployed state is stale. For Keto,
a stale exclusion (a user who became a contractor but still has
access) fails open.

- Run your export script on a schedule, for example hourly for Keto
  and daily for catalogs. Have it open a pull request when the snapshot
  changes.
- Let snapshot pull requests go through the same checks. Approve them
  quickly: they usually only change who has access, and the access diff
  shows exactly that.
- The nightly drift check compares the live target with a translation
  of the committed snapshot. A drift issue after a snapshot change means
  the change has not been applied yet.

## 8. Day-to-day maintenance

### 8.1 Changing the policy

1. Edit `policies.cedar` on a branch, locally or with an AI agent.
2. Run the checks locally (§8.7).
3. Open a pull request. Read the sticky comment:
   - the **verdict**, with every property that is not proved;
   - the **access diff**: who gains and who loses which actions on
     which resources;
   - **untranslatable rules** per target.
4. A reviewer approves the policy change. After merge, an environment
   reviewer approves the deployment from the same diff.

### 8.2 Adding a resource, principal or tool

- **New table or column:** add it to the snapshot with every ranked
  attribute (`L4` fails on a missing one). Its LF-Tags are generated.
- **New principal:** add it to the snapshot. Lake Formation also needs
  its IAM role (`role_arn` pattern). With `role_type`, add the role to
  the snapshot instead; a new user needs nothing unless you want them as
  a fixture. Google role-class mode needs it in
  a `members` list.
- **New agent tool:** add the action to the schema, and to the tool
  group if it belongs to one. Then write the rule that permits it.
  Until then it is denied everywhere. Invariant I4-style checks
  (`actions_matching` a future prefix) catch new tools that a broad
  rule would allow. The AgentCore plan fails if the policy names a tool
  the gateway does not have.

### 8.3 When a check fails

| Output | Meaning | What to do |
|---|---|---|
| `L1`…`L10` lint error | the rule is unsafe or outside what can be proved | fix the located rule; the README lists each code |
| invariant `refuted` | a real request breaks the property | `authztools explain --bundle out/audit --counterexample <id>` replays it; fix the rule or, if the access is intended, the envelope |
| invariant `unknown` / `timeout` | not proved | treated as a failure; simplify the rule or split the invariant |
| target soundness failed | the generated config would allow something the policy denies | report it as a bug in `authztools`; do not deploy |
| untranslatable rule not acknowledged | a target cannot enforce a rule | accept the gap in `acknowledged`, change the rule, or use a mode that enforces it |
| `DW-SESSION-1` note | the temporal cap can be reset by a new session | informational: keep a non-temporal control for anything that must hold |

### 8.4 Drift issues

The nightly job opens or updates one issue per target labelled
`authz-drift`.

- **Fail-open drift** is an excess grant, a removed deny, or a mode
  downgraded to `LOG_ONLY` or `DRY_RUN`. Treat it as an incident:
  1. Find who changed it.
  2. Restore the policy: run the workflow manually on the default branch
     with `operation: apply`.

  That run signs its bundle like a push to the default branch does. It
  applies only the current head of the branch. Re-running an older run
  is refused unless you set `allow-superseded: true` for a deliberate
  rollback.
- **Fail-closed drift** is a missing grant. It is usually an apply that
  did not run.

If the change was intended, put it in the policy instead.

### 8.5 Upgrading `authztools`

Merge the Dependabot pull request that moves the workflow pin. The
workflow installs the matching CLI and toolchain. New lint rules or
proofs may fail on rules that passed before. That is the point: fix
them in the same pull request.

### 8.6 Promoting to enforcing

AgentCore and Google deploy first in a non-enforcing mode. After the
staging period:

1. Check the gateway's decision logs for would-be denials of requests
   that should be allowed.
2. Run the workflow manually with `operation: promote`.
3. The environment reviewer approves.

The pipeline never moves a target from enforcing back to a staging
mode. That would fail open; do it by hand if you must, and expect a
drift issue.

### 8.7 Local loop

```bash
authztools lint cedar --schema policy/schema.cedarschema --policies policy/policies.cedar \
  --entities data/entities.json --rank classification=0..2 --rank clearance=0..2 --tool-group crm
authztools lint dogwood policy/policies.dw
authztools report --config authztools.yaml --out out/audit   # everything the CI check runs
```

Install `authztools` and the pinned toolchain as the
[README](../../README.md#install) describes. A pre-commit hook that runs
the two lint commands gives the fastest feedback. `report` takes longer
because it runs every proof.

### 8.8 Working with AI coding agents

Add this to `AGENTS.md` (or `CLAUDE.md`):

```markdown
## Authorization policy

- The source of truth is policy/policies.cedar (+ policies.dw). Never edit
  generated target files or deploy anything by hand.
- Every rule needs a unique @id. Put exceptions in forbid rules.
- After every edit run `authztools report --config authztools.yaml --out out/audit`
  and read out/audit/report.md. Exit 0 is required. For a refuted invariant run
  `authztools explain --bundle out/audit --counterexample <id>` and fix the rule.
  Never weaken an invariant or envelope to make a check pass; ask a human.
- Do not add entries to `acknowledged` without a human's approval.
```

The checks give an agent exact, located feedback, and the approval
gates keep a person in the loop before anything is deployed.

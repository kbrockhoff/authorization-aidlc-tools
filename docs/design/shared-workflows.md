# Design: Shared GitHub Actions Workflows for Policy Repositories

**Status:** Draft
**Date:** 2026-12-15
**Tracks:** beads `authztools-4xr` (this spec), epic `authztools-1bp` (build-out);
intent [§2 workflow, G5, G6, G7](../../intent.md#4-goals)
**Plan:** [shared-workflows-plan.md](shared-workflows-plan.md)
**User guide:** [../guide/policy-repository.md](../guide/policy-repository.md)

## 1. Purpose

Teams keep their authorization policy in their own repository: Cedar
source, Dogwood temporal rules, invariants, entity snapshots and one
config file per enforcement target. Each team should not have to write
its own pipeline. This project publishes one **reusable workflow**
(`on: workflow_call`) for each target, plus one shared verification
workflow they all call. A policy repository's CI is then a few lines of
YAML for each target.

| Workflow | Target | Deploys with |
|---|---|---|
| `authz-check.yml` | none (shared): lint, verify, temporal proofs, signed audit report | nothing |
| `authz-lakeformation.yml` | AWS Lake Formation and IAM | Terraform or CloudFormation emitted by `translate lakeformation` |
| `authz-agentcore.yml` | Amazon Bedrock AgentCore Policy | AgentCore control-plane API (`authztools agentcore apply`, new) |
| `authz-google.yml` | Google Agent Gateway (IAM UAP) | IAM policy and binding APIs (`authztools google apply`, new) |
| `authz-keto.yml` | Ory Keto | `authztools keto apply` (exists) |

The workflows implement the loop intent §2 describes: write the policy,
run the checks, review a human-readable access diff, then apply.

## 2. Principles

- **Fail closed at every gate.** A job passes only on exit 0. Exit 1
  (findings, failed verdict, drift) and exit 2 (refused, toolchain
  mismatch, usage) both fail it. The workflows never use
  `continue-on-error` to turn a failure into a pass. Steps that must run
  after a failure (uploading the report, SARIF, the job summary) use
  `if: always()` and fail the job at the end.
- **What is applied is what was verified and reviewed.** The plan job
  writes the target plan into the audit bundle. On `main` the bundle is
  signed (release profile, keyless). The apply job verifies the
  attestation and checks that every file it applies is an attested
  subject with a matching digest. It never translates again.
- **Restrictive changes first.** Every apply orders its changes so that
  a half-finished run is never more permissive than both the old and
  the new state. Keto already does this
  ([README](../../README.md#apply-tuples-to-a-deployed-keto)). Each new
  apply command must do the same for its target (§6).
- **Least privilege, split by job.** Plan and drift jobs use a
  read-only cloud role. Only the apply job gets the write role, and only
  through a protected GitHub environment with required reviewers and a
  `main`-only deployment branch policy. Credentials come from OIDC
  (AWS `configure-aws-credentials`, Google Workload Identity
  Federation). No long-lived cloud keys are stored.
- **Staged enforcement.** Targets that have a dry-run mode (AgentCore
  `LOG_ONLY`, Google `DRY_RUN`) deploy in that mode first. Promotion to
  enforcing is a separate, approved operation.
- **Pinned and reproducible.** Callers pin the workflow by commit SHA
  (with the tag in a comment). The workflow installs the same
  `authztools` version and the toolchain pins of that version. A version
  mismatch refuses to run, as it does locally.
- **One owner per surface.** The tool owns the resources it generates
  (ADR-0002 decision 3 for Keto; the same rule for AgentCore engines and
  Google policies it manages). Drift reports anything written outside
  it.

## 3. Common interface

### 3.1 Calling a workflow

```yaml
# .github/workflows/authz.yml in the policy repository
on:
  pull_request:
  push: {branches: [main]}
  schedule: [{cron: "23 5 * * *"}]   # nightly drift check
  workflow_dispatch:
    inputs:
      operation: {type: choice, options: [plan, apply, drift, promote], default: plan}

permissions: {contents: read}

jobs:
  lakeformation:
    uses: kbrockhoff/authorization-aidlc-tools/.github/workflows/authz-lakeformation.yml@<sha> # vX.Y.Z
    permissions: {contents: read, id-token: write, pull-requests: write, security-events: write, issues: write}
    with:
      config: policy/authztools.yaml
      target: aws-lf
      environment: prod-data
      operation: ${{ inputs.operation || 'auto' }}
      aws-region: us-east-1
    secrets:
      plan-role-arn: ${{ secrets.AUTHZ_LF_PLAN_ROLE_ARN }}
```

The apply role is not a caller secret. It is an **environment secret**
of the protected environment (`AUTHZ_APPLY_ROLE_ARN`), which only the
apply job can read because only that job declares
`environment: ${{ inputs.environment }}`.

### 3.2 Inputs shared by every target workflow

| Input | Default | Meaning |
|---|---|---|
| `config` | `authztools.yaml` | the `authztools report` config (all targets except Keto, §7.4) |
| `target` | required | target id in `config.targets` |
| `environment` | required | GitHub environment for apply (reviewers, branch policy, apply secrets) |
| `operation` | `auto` | `auto`, `plan`, `apply`, `drift` or `promote`. `auto`: `pull_request` → plan, `push` to the default branch → plan then apply, `schedule` → drift |
| `authztools-version` | this release | must match the workflow's own tag; set by release-please |
| `runs-on` | `"ubuntu-24.04"` | JSON runner label(s); Keto apply usually needs a self-hosted runner (§7.4) |
| `fail-on-drift` | `true` | the drift job fails when drift is found (it always opens or updates an issue) |
| `pr-comment` | `true` | post or update one sticky PR comment with the plan and access diff |

### 3.3 Jobs and artifacts

Every target workflow has the same four jobs. Which ones run depends on
`operation`.

| Job | Runs for | Cloud role | Produces |
|---|---|---|---|
| `check` | plan, apply | none | `authz-bundle` artifact: audit report bundle with `plans/<target>/`; signed on the default branch |
| `plan` | plan, apply | read-only | `authz-plan` artifact: IaC plan or change list, access diff, live-state fingerprint |
| `apply` | apply | write (environment) | apply log; post-apply drift result (must be empty) |
| `drift` | drift | read-only | drift report; an issue labelled `authz-drift` |

`promote` runs `check`, `plan` and then `apply` with the target's
enforcing mode instead of its staging mode.

### 3.4 Exit codes and summaries

Every step that runs `authztools` keeps the CLI contract: 0 pass,
1 findings or failed verdict, 2 refused. Each job writes a Markdown
summary to `$GITHUB_STEP_SUMMARY` (verdict, failed properties with their
`authztools explain` command, untranslatable rules, access diff). SARIF
goes to code scanning when the caller grants `security-events: write`
(private repositories need GitHub Code Security for that). Pull requests
from forks get a read-only token and no secrets: they run `check` only,
and the plan appears in the job summary instead of a PR comment.

### 3.5 Concurrency

`concurrency: authz-<target>-<environment>` with
`cancel-in-progress: false` on plan and apply, so two merges never apply
out of order and an apply is never cancelled half-way. Pull request
runs use their own group, `authz-<target>-pr-<number>`, and cancel
superseded runs.

## 4. Shared pieces

### 4.1 `setup-authztools` composite action

`.github/actions/setup-authztools` in this repository:

1. checks out `kbrockhoff/authorization-aidlc-tools` at `v<version>`
   (or a given `ref`) into `.authztools/`, without keeping credentials.
   This repository's own CI passes `source: .` instead;
2. restores `.authztools/.tools` from the cache. The key is the OS, the
   architecture and the hash of `tools/install-toolchain` and
   `tools/install-iac`, which hold the pins. On a miss, when the tree is
   exactly a release tag, it first installs that release's signed
   prebuilt archive (`tools/fetch-toolchain`, `authztools-1bp.18`). It then
   runs `tools/install-toolchain`, which builds whatever is still missing.
   Building cedar and dogwood from crates.io takes minutes;
3. installs the CLI with `uv sync --locked --no-dev`, so dependencies
   come from the same tree's `uv.lock`. It then puts `.authztools/.venv/bin`
   on `PATH` and exports `AUTHZTOOLS_TOOLCHAIN_DIR`;
4. runs `authztools toolchain`, which fails on any pin mismatch, and
   checks that `authztools --version` equals `version`.

The tool, its toolchain pins and the installer then always come from one
tagged source tree.

### 4.2 `authz-check.yml`

Shared by every target workflow (nested `workflow_call`) and callable on
its own for repositories with no deployment yet.

```mermaid
flowchart TD
    A([workflow_call: config, target, profile]) --> B[checkout policy repo]
    B --> C[setup-authztools: install pinned CLI and toolchain]
    C --> D[authztools toolchain: check pins]
    D --> E[lint cedar]
    D --> F[lint dogwood, if temporal configured]
    D --> G[lint rebac, if declarations present]
    E & F & G --> H{"event is push to default branch?"}
    H -- no --> I["authztools report --profile dev --out bundle"]
    H -- yes --> J["authztools report --profile release --out bundle<br/>keyless signature: Fulcio cert, Rekor entry"]
    J --> K["authztools attestation verify<br/>identity: authz-check.yml at its tag<br/>repository and ref: the caller's"]
    I & K --> L["upload authz-bundle artifact (always)"]
    L --> M["upload findings.sarif to code scanning (always)"]
    M --> N["job summary: verdict, failed properties, explain commands"]
    N --> O{"all exit codes 0?"}
    O -- yes --> P([pass: outputs bundle-digest, verdict])
    O -- no --> Q([fail])
```

`authztools report` already runs Cedar lint, SymCC verification, the
temporal proofs, every configured translation with its soundness proof,
and the compliance mapping. The separate lint steps give earlier,
located feedback and annotate the PR diff.

**Signing identity.** For a reusable workflow, Fulcio puts the *called*
workflow in the certificate's subject (`job_workflow_ref`), and the
caller in the GitHub extensions. So the identity is
`https://github.com/kbrockhoff/authorization-aidlc-tools/.github/workflows/authz-check.yml@refs/tags/vX.Y.Z`,
and the verification must also check the caller's repository and ref.
Today `authztools attestation verify` takes only an exact identity; it
gains `--certificate-github-workflow-repository` and
`--certificate-github-workflow-ref`, passed through to cosign
(`authztools-1bp.3`).

### 4.3 Access diff

Reviewers need "who gains or loses what" (intent G6). The `plan` job
builds the base bundle by running `authztools report --profile dev` on
the pull request's base commit (cached by base SHA), then runs the new
`authztools diff --base <bundle> --head <bundle>` (`authztools-1bp.4`).
It compares the bundles' `effective_access` sections and each target's
plan, and writes Markdown for the PR comment and JSON for agents.

## 5. Plan-to-apply integrity

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Author (person or agent)
    actor Rev as Reviewer
    participant GH as GitHub
    participant Chk as check job
    participant Pln as plan job (read-only role)
    participant App as apply job (environment)
    participant Sig as Sigstore (Fulcio, Rekor)
    participant Tgt as Target platform

    Dev->>GH: open pull request
    GH->>Chk: pull_request
    Chk->>Chk: lint, verify, translate, report (dev profile)
    Chk-->>GH: bundle, SARIF, summary
    GH->>Pln: needs check
    Pln->>Tgt: read live state
    Pln->>Pln: target plan, access diff vs base, state fingerprint
    Pln-->>GH: sticky PR comment
    Rev->>GH: review policy diff and access diff, approve
    Dev->>GH: merge to main
    GH->>Chk: push
    Chk->>Sig: sign bundle (OIDC, keyless)
    Chk->>Chk: attestation verify
    GH->>Pln: needs check
    Pln->>Tgt: read live state
    Pln-->>GH: authz-plan artifact, summary
    GH->>Rev: environment approval request
    Rev->>GH: approve deployment
    GH->>App: environment secrets, OIDC
    App->>Sig: attestation verify, plan files are attested subjects
    App->>Tgt: re-read live state, compare with plan fingerprint
    App->>Tgt: apply, restrictive changes first
    App->>Tgt: drift check
    App-->>GH: result, summary
```

If the live state changed between plan and apply (fingerprint
mismatch), the apply refuses with exit 2 and the run must be planned
again. Terraform enforces this itself through its saved plan;
CloudFormation through the change set; the API-based targets through
the fingerprint the plan records.

## 6. Requirements on the new apply and drift commands

Lake Formation, AgentCore and Google need `apply`, `drift` and
live-state commands like Keto's. Each must:

1. **Refuse before writing** (exit 2) unless the soundness proof in the
   attested bundle passed, the plan's files are attested subjects, and
   the live-state fingerprint matches.
2. **Order changes restrictive-first:** add denies and narrowing, then
   remove grants, then add grants, then remove denies.
3. **Check drift after applying.** Drift must be empty, or the apply
   fails.
4. **Report drift that fails open separately** from drift that fails
   closed. Fail-open drift (excess grants, removed denies, a target
   left in a non-enforcing mode it should not be in) always fails the
   job; fail-closed drift is reported, and fails only with
   `fail-on-drift`.
5. **Support `--dry-run`** to print the change list. The `plan` job
   uses it.
6. **Run every call through `authztools.toolchain`** or a typed client
   module, with recorded fixtures for tests, following the project's
   no-subprocess rule.

## 7. Target workflows

### 7.1 `authz-lakeformation.yml`

This workflow is for accounts without `terraform-aws-lakehouse`. In a
lakehouse account the module and its reconciler are the only writers of
Lake Formation resources
([ADR-0004](../adr/0004-lakehouse-policy-authority.md)). There, the
`lakehouse-abac` target generates the module's
`tenants/<tenant>.abac.auto.tfvars.json`. The lakehouse deployment
pipeline verifies its committed copy against the signed bundle before
`terraform plan`, with `authztools attestation verify --deployed
tenants/<tenant>.abac.auto.tfvars.json` (by digest of the attested subject
`plans/<target>/tenants/<tenant>.abac.auto.tfvars.json`; consumer steps in
[the guide](../guide/policy-repository.md), §5.5.1, `authztools-ngl.11`), and the reconciler's `desired.json` (checked
against the proved mappings, `desired:` on the target) before packaging
the reconciler (`authztools-ngl.10`). The nightly drift check for a lakehouse tenant is
`authztools lakehouse drift`: grants carrying the reconciler's ownership
marker are owned, the account state's personas are declared, and any
other grant fails open (`authztools-ngl.9`). The account state, generated
from the module's `tenants` input and `attribute_mappings` output, is
part of the I6 model.

Extra inputs: `iac` (`terraform` or `cloudformation`), `aws-region`,
`terraform-backend-config` (path; Terraform only), `stack-name`
(CloudFormation only). Secrets: `plan-role-arn`; environment secret
`AUTHZ_APPLY_ROLE_ARN`.

```mermaid
flowchart TD
    S([trigger]) --> OP{operation}
    OP -- "plan / apply / promote" --> CHK[[authz-check.yml]]
    OP -- drift --> D1

    subgraph plan [plan job: read-only role]
        P1[assume plan role via OIDC] --> P2["authztools lakeformation account-state<br/>IAMAllowedPrincipals, hybrid mode, S3 access to registered locations"]
        P2 --> P3["authztools translate lakeformation --account-state<br/>LF-Tags, tag-expression grants, data cells filters, I6 proof"]
        P3 --> P4{iac}
        P4 -- terraform --> P5["terraform init (caller backend), plan -out tfplan"]
        P4 -- cloudformation --> P6["cfn-lint, create change set (not executed)"]
        P5 & P6 --> P7["authztools diff vs base bundle"]
        P7 --> P8["upload authz-plan; PR comment and summary"]
    end

    CHK --> P1
    P8 --> AP{"operation is apply<br/>and ref is default branch?"}
    AP -- no --> END1([done])
    AP -- yes --> GATE{{"environment approval<br/>required reviewers"}}

    subgraph apply [apply job: environment write role]
        A1["attestation verify, plan files attested"] --> A5["revoke-iam-allowed-principals.sh first<br/>clear IAM-only defaults in scope (can only deny)"]
        A5 --> A2{iac}
        A2 -- terraform --> A3["terraform apply tfplan<br/>settings, tags, assignments and filters before grants<br/>(prevent_destroy on data lake settings)"]
        A2 -- cloudformation --> A4["execute change set, same order via DependsOn<br/>(APPEND settings, DeletionPolicy Retain)"]
        A3 & A4 --> A6["authztools lakeformation drift"]
        A6 --> A7{drift empty?}
    end

    GATE --> A1
    A7 -- yes --> OK([deployed])
    A7 -- no --> F1([fail])

    subgraph drift [drift job: read-only role]
        D1[assume plan role via OIDC] --> D2[setup-authztools] --> D3["authztools lakeformation drift<br/>grants, tags, filters, admins, IAM bypass"]
        D3 --> D4{drift?}
        D4 -- no --> D5([clean])
        D4 -- yes --> D6["open or update issue labelled authz-drift"] --> D7([fail if fail-open drift or fail-on-drift])
    end
```

Notes:

- **Data lake settings.** The emitters already follow the measured
  behaviour (bd memory `lakeformation-datalakesettings-measured`):
  CloudFormation uses `APPEND` with `DeletionPolicy: Retain`, Terraform
  uses `prevent_destroy`, and the revoke script clears the defaults.
  The workflow never runs `terraform destroy` or deletes the stack.
- **Restrictive-first** (`authztools-1bp.8`):
  - The revoke script runs before the IaC.
  - The emitted `depends_on` (Terraform) and `DependsOn`
    (CloudFormation) make every grant wait for the data lake settings,
    every LF-Tag and every assignment. A filter grant also waits for its
    filter. A test checks this against Terraform's own graph
    (`terraform graph`).
  - Removed grants are destroyed before the tags they relied on.
    Replacements destroy before they create.
  - Not yet measured: whether an in-place update of a tag assignment
    can run before an unrelated grant is destroyed in the same apply.
    This is tracked as a sandbox check (`authztools-1bp.22`).
- **IAM bypass** (hole classes 8a.1 to 8a.3) is checked twice: as input
  to the I6 proof through `--account-state`, and by drift.

### 7.2 `authz-agentcore.yml`

Extra inputs: `aws-region`, `stage` (`log-only` or `enforce`; default
`log-only`). Secrets as for Lake Formation.

```mermaid
flowchart TD
    S([trigger]) --> OP{operation}
    OP -- "plan / apply / promote" --> CHK[[authz-check.yml]]
    OP -- drift --> D1

    subgraph plan [plan job: read-only role]
        P1[assume plan role via OIDC] --> P2["authztools agentcore tools<br/>read gateway tool definitions"]
        P2 --> P3{"every tool in the policy and in<br/>agentcore.yaml exists on the gateway?"}
        P3 -- no --> PF([fail: renamed or removed tool])
        P3 -- yes --> P4["authztools translate agentcore<br/>restricted Cedar, claims as tags, I6 proof"]
        P4 --> P5["authztools lint agentcore-bounds<br/>rounding-safe number bounds"]
        P5 --> P6["authztools agentcore apply --dry-run<br/>policies to create, update, delete; mode changes"]
        P6 --> P7["authztools diff vs base bundle"]
        P7 --> P8["upload authz-plan; PR comment and summary"]
    end

    CHK --> P1
    P8 --> AP{"operation is apply or promote<br/>and ref is default branch?"}
    AP -- no --> END1([done])
    AP -- yes --> GATE{{"environment approval"}}

    subgraph apply [apply job: environment write role]
        A1["attestation verify, plan files attested"] --> A2{"live state matches plan fingerprint?"}
        A2 -- no --> AF([refuse: plan again])
        A2 -- yes --> A3["1 create and update forbids<br/>2 delete removed permits<br/>3 update and create permits<br/>4 delete removed forbids"]
        A3 --> A4["wait for every policy ACTIVE;<br/>record built-in analysis statusReasons (secondary signal)"]
        A4 --> A5{operation}
        A5 -- apply --> A6["engine attached to gateway in LOG_ONLY<br/>(first deploy) or mode unchanged"]
        A5 -- promote --> A7["switch engine attachment to ENFORCE"]
        A6 & A7 --> A8["authztools agentcore drift"]
        A8 --> A9{drift empty?}
    end

    GATE --> A1
    A9 -- yes --> OK([deployed])
    A9 -- no --> F1([fail])

    subgraph drift [drift job: read-only role]
        D1[assume plan role via OIDC] --> D2[setup-authztools] --> D3["authztools agentcore drift<br/>policies in engine, enforcement modes, gateway attachment,<br/>tools added to the gateway"]
        D3 --> D4{drift?}
        D4 -- no --> D5([clean])
        D4 -- yes --> D6["open or update issue labelled authz-drift"] --> D7([fail if fail-open drift or fail-on-drift])
    end
```

Notes:

- **Rollout.** The first deploy attaches the engine in `LOG_ONLY`.
  Engine-level `LOG_ONLY` lets every call through, so it is a staging
  mode only. `promote` switches it to `ENFORCE` and needs its own
  approval. A later apply never turns an `ENFORCE` engine back to
  `LOG_ONLY`: that would fail open, and the command refuses it.
- **New gateway tools.** A tool added to the gateway that the policy
  does not name is denied by default (an engine with no matching permit
  denies). Drift still reports it, so the policy owner sees it.
  Invariant I4 covers future tools through the configured sentinels.
- **Temporal rules** are deployed with the rest. Their caps are defence
  in depth only (ADR-0002 decision 2), and the report says so.

### 7.3 `authz-google.yml`

Extra inputs: `workload-identity-provider`, `stage` (`dry-run` or
`enforced`; default `dry-run`). Secrets: `plan-service-account`;
environment secret `AUTHZ_APPLY_SERVICE_ACCOUNT`.

```mermaid
flowchart TD
    S([trigger]) --> OP{operation}
    OP -- "plan / apply / promote" --> CHK[[authz-check.yml]]
    OP -- drift --> D1

    subgraph plan [plan job: read-only service account]
        P1["google-github-actions/auth<br/>Workload Identity Federation"] --> P2["authztools google preflight<br/>org constraint iam.managed.disableAccessPolicyBinding off,<br/>binding limit (Agent Registry check: authztools-1bp.25)"]
        P2 --> P3["authztools translate google<br/>accept or role-class mode, untranslatable report"]
        P3 --> P4["authztools google apply --dry-run<br/>UAPs and bindings to change, split within limits"]
        P4 --> P5["authztools diff vs base bundle"]
        P5 --> P6["upload authz-plan; PR comment and summary<br/>(lists acknowledged gaps)"]
    end

    CHK --> P1
    P6 --> AP{"operation is apply or promote<br/>and ref is default branch?"}
    AP -- no --> END1([done])
    AP -- yes --> GATE{{"environment approval"}}

    subgraph apply [apply job: environment service account]
        A1["attestation verify, plan files attested"] --> A2{"live state matches plan fingerprint?"}
        A2 -- no --> AF([refuse: plan again])
        A2 -- yes --> A3["1 DENY rules and narrowed ALLOW rules<br/>2 remove ALLOW rules<br/>3 add ALLOW rules<br/>4 remove DENY rules"]
        A3 --> A4{operation}
        A4 -- apply --> A5["new policies in DRY_RUN;<br/>existing enforcement mode unchanged"]
        A4 -- promote --> A6["set iamEnforcementMode ENFORCED"]
        A5 & A6 --> A7["create or update policy bindings<br/>(project or Agent Gateway)"]
        A7 --> A8["authztools google drift"]
        A8 --> A9{drift empty?}
    end

    GATE --> A1
    A9 -- yes --> OK([deployed])
    A9 -- no --> F1([fail])

    subgraph drift [drift job: read-only service account]
        D1[Workload Identity Federation] --> D2[setup-authztools] --> D3["authztools google drift<br/>owned UAP rules and binding, foreign UAPs,<br/>project roles/iap.egressor grants"]
        D3 --> D4{drift?}
        D4 -- no --> D5([clean])
        D4 -- yes --> D6["open or update issue labelled authz-drift"] --> D7([fail if fail-open drift or fail-on-drift])
    end
```

Notes:

- **Dry run is unverified** (`authztools-1bp.24`). The IAM v3 API
  reference shows no dry-run or enforcement-mode field on access policies
  or bindings. Until the real mechanism is documented or measured, the
  `DRY_RUN` → `ENFORCED` rollout above is a design intent. Drift does not
  check the mode, and says so.
- **Classic allow policies.** A classic IAM grant of `roles/iap.egressor`
  also allows egress (intent §7c). Drift treats any such grant on the
  bound resources as an excess grant.
- **Role-class mode** makes the role-class-to-identity mapping a
  `data-binding` assumption. The PR comment repeats it so reviewers see
  when membership changes.

### 7.4 `authz-keto.yml`

Keto goes through `authztools report` like the other targets
(`authztools-1bp.17`). The report config's source is the Cedar ReBAC
encoding, and the target is `{kind: keto, config: <deployed keto.yml>}`.
The report proves the invariants and I6 for the Keto configuration, and
it checks the deployed `keto.yml` (strict mode, read depth, write API) as
error findings. The only finding a target can `accept` is
`KETO-WRITE-EXPOSED`. The signed bundle attests `tuples.json`, the OPL and
`keto.yml`.

Extra inputs:

- `read-url`, `write-url` and `exposed-urls`. The plan job probes the
  `exposed-urls` from outside, to check that the write API does not
  answer there.
- `rebac-declarations` (optional).
- `apply-runs-on`.
- `serve-local-keto`, for testing only. It serves the pinned Keto on the
  runner with the deployed config.

Plan and apply both re-translate and require `tuples.json` and the OPL to
match the attested copies byte for byte. Apply also needs a signed
bundle, with these files as attested subjects. Before writing, apply
re-reads the live tuple drift. It refuses if the drift differs from the
plan job's, because tuples changed during approval would make the
changes differ from the reviewed ones.

The workflow writes tuples only. Deploying `namespaces.keto.ts` and
`keto.yml` is the platform's job. After apply, and in every drift run,
`authztools keto verify-live` asks the running Keto every snapshot
request and compares each answer with the attested OPL and tuples. A
server that runs a stale OPL therefore fails, even when its tuples are
right.

```mermaid
flowchart TD
    S([trigger]) --> OP{operation}
    OP -- "plan / apply" --> CHK[["authz-check.yml<br/>report with kind: keto: lint, invariants, I6,<br/>deployed keto.yml checks, signed bundle"]]
    OP -- drift --> D1

    subgraph plan [plan job: reaches Keto read API]
        P0["authztools lint rebac, if declarations"] --> P1["authztools keto diff<br/>local Keto, every snapshot request vs Cedar"]
        P1 --> P2["authztools keto apply --dry-run<br/>tuple changes in safe order"]
        P2 --> P3["authztools keto drift"]
        P3 --> P4["upload authz-plan; PR comment and summary"]
    end

    CHK --> P0
    P4 --> AP{"operation is apply<br/>and ref is default branch?"}
    AP -- no --> END1([done])
    AP -- yes --> GATE{{"environment approval"}}

    subgraph apply ["apply job: runner that reaches the loopback write API"]
        A1["attestation verify, tuples.json attested"] --> A2["authztools keto apply<br/>preflight: proof, strict mode, depth, write API, namespaces"]
        A2 --> A3["1 add bans  2 remove excess grants<br/>3 add grants  4 remove excess bans"]
        A3 --> A4["drift must be empty"]
    end

    GATE --> A1
    A4 --> OK([deployed])

    subgraph drift [drift job]
        D1[setup-authztools] --> D2["authztools keto drift --entities current snapshot"]
        D2 --> D3{drift?}
        D3 -- no --> D4([clean])
        D3 -- yes --> D5["open or update issue labelled authz-drift"] --> D6([fail on excess grant or missing exclusion])
    end
```

Notes:

- **Reaching the write API.** The write API must be bound to loopback
  (`KETO-WRITE-EXPOSED`). The apply job therefore runs on a self-hosted
  runner on the Keto host or in its pod network (`apply-runs-on`). The
  reusable workflow has no caller-supplied pre-step, so the runner itself
  must reach the write API; a port-forward has to be set up on the
  runner, outside the workflow. Accept
  `KETO-WRITE-EXPOSED` only when a network control restricts the write
  API to that runner.
- **Snapshot freshness.** Tuples are snapshot-bound. A stale
  materialised forbid fails open, so the snapshot must be refreshed and
  applied whenever relationships or attributes change (user guide §7).
- **Effective access.** The report lists the Keto target under "enforced
  on" for each grant Keto would allow (`authztools-1bp.23`). An offline
  evaluator decides this by running the generated permits over the
  generated tuples. A test checks it against a running Keto, request by
  request. The live `keto diff` in the plan job also checks every
  snapshot request against Cedar.

## 8. Security considerations

| Threat | Control |
|---|---|
| A pull request changes the workflow to skip checks | The policy repository's ruleset requires the `check` and `plan` jobs; CODEOWNERS covers `.github/` |
| A pull request from a fork reads cloud secrets | `pull_request` from forks gets no secrets or OIDC write; no `pull_request_target` anywhere |
| A compromised feature branch assumes the apply role | Apply role trust requires `sub` = `repo:<org>/<repo>:environment:<env>`; the environment allows `main` only and requires reviewers |
| Another repository's workflow assumes a role | Trust conditions name the repository; optional OIDC subject customisation adds `job_workflow_ref` so only this project's workflow can assume it |
| Applying an artifact that was not verified | Apply verifies the attestation and the subject digest of each applied file |
| Tag moved on this repository | Callers pin by SHA; Dependabot or Renovate updates the pin |
| Apply interrupted half-way | Restrictive-first ordering; drift on the next run |
| Signature over private policy published | Keyless signing writes the certificate and the bundle digest (not the policy) to the public Rekor log. Repositories that cannot accept that use `signing-key` (KMS URI) instead |

## 9. Out of scope

- Other CI systems. The CLI contract is the integration point; the
  workflows are a thin layer over it.
- Creating the cloud roles, the Keto deployment or the AgentCore
  gateway. The user guide gives templates; the policy repository owns
  them.
- Exporting entity snapshots from an IdP or catalog. The repository
  provides the snapshot (user guide §7).

## 10. Open questions

1. Should `promote` require evidence from the staging period, such as
   no would-be denials from expected callers in the `LOG_ONLY` decision
   logs? Proposed: report the count in the plan, do not gate on it.
2. Should base bundles come from the last `main` run's artifact instead
   of a rebuild? Rebuilding is self-contained but doubles the check
   time on pull requests.
3. ~~Prebuilt toolchain archives~~ Done (`authztools-1bp.18`): each
   release signs and attaches one archive per platform. Cold-cache setup
   time is measured on the first release.

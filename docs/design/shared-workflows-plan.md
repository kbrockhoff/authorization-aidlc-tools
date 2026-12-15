# Plan: Shared GitHub Actions Workflows

**Status:** Draft
**Date:** 2026-12-15
**Spec:** [shared-workflows.md](shared-workflows.md)
**Epic:** beads `authztools-1bp` (`bd show authztools-1bp`; `bd ready` lists what can start)

The plan builds the shared pieces first, then each target in order of
how much already exists: Keto has apply and drift, Lake Formation has
emitters and a measured settings model, and AgentCore and Google need
new control-plane commands. Every workflow lands with a self-test
against the example policy repository.

## Phases

```mermaid
flowchart TD
    subgraph P1 [Phase 1: shared foundation]
        direction LR
        I1[".1 setup-authztools action"] --> I2[".2 authz-check.yml"]
        I3[".3 attestation verify:<br/>workflow identity, --subject"] --> I2
        I4[".4 authztools diff (G6)"]
        I20[".20 release: version<br/>workflows with the CLI"]
    end
    subgraph P2 [Phase 2: Keto]
        I17[".17 Keto signed bundle"] --> I19[".19 authz-keto.yml"]
    end
    subgraph P3 [Phase 3: Lake Formation]
        I5[".5 account-state collector"] --> I7[".7 authz-lakeformation.yml"]
        I6[".6 drift"] --> I7
        I8[".8 restrictive-first emitters"] --> I7
    end
    subgraph P4 [Phase 4: AgentCore]
        I9[".9 gateway tool check"] --> I12[".12 authz-agentcore.yml"]
        I10[".10 apply, staged enforcement"] --> I12
        I11[".11 drift"] --> I12
    end
    subgraph P5 [Phase 5: Google]
        I13[".13 preflight"] --> I14[".14 apply, DRY_RUN to ENFORCED"] --> I16[".16 authz-google.yml"]
        I13 --> I16
        I15[".15 drift"] --> I16
    end
    subgraph P6 [Phase 6: adoption]
        I21[".21 example repo and self-test"]
        I18[".18 prebuilt toolchain archives"]
    end

    P1 -- ".1 .2 .3 .4" --> P2 & P3 & P4 & P5
    P2 & P3 & P4 & P5 -- "every target workflow" --> P6
    I20 -. ".20 needed by .21" .-> I21
```

Issue ids are children of `authztools-1bp` (`.1` is `authztools-1bp.1`).

| Phase | Issues | Exit criterion |
|---|---|---|
| 1. Shared foundation | .1, .3, .4, .20, then .2 | `ci.yml` itself uses `setup-authztools`; `authz-check.yml` called from a test job signs and verifies a nested-workflow bundle |
| 2. Keto | .17, .19 | self-test with a Keto service container: plan, apply, drift clean |
| 3. Lake Formation | .5, .6, .8, then .7 | apply to the dev sandbox account, drift clean, settings never destroyed |
| 4. AgentCore | .9, .10, .11, then .12 | `LOG_ONLY` deploy, `promote` to `ENFORCE`, drift clean, all resources torn down (as the weekly probe does) |
| 5. Google | .13, .14, .15, then .16 | plan-only self-test; live apply once a sandbox project exists |
| 6. Adoption | .21, .18 | example repo green for all four targets; user guide checked against it |

Phases 2 to 5 are independent once phase 1 is done and can run in
parallel. Keto goes first because its commands exist: it proves the
workflow shape before the cloud targets.

## Conventions every issue follows

- **CLI before workflow.** Each new behaviour is an `authztools`
  subcommand with exit codes 0/1/2, `--dry-run` where it writes, and
  JSON output. The workflow only sequences commands, so the same steps
  run locally and in other CI systems.
- **No subprocess outside `authztools.toolchain`.** New tool calls
  (cosign flags, `terraform`) get a parser and a golden case in
  `tests/golden_cases.py`. Cloud APIs go through a typed client module
  with recorded-response fixtures, so unit tests run offline.
- **Live checks in sandboxes only.** AWS checks use the `development`
  environment and OIDC role, like `agentcore-probe.yml`: ephemeral,
  run-id-named resources and teardown under `if: always()`. Measured
  platform behaviour is recorded with `bd remember`.
- **Workflows are pinned.** Third-party actions by SHA with the version
  in a comment, as in `ci.yml`. `actionlint` runs on
  `.github/workflows/` in CI (added with .2).
- **Docs move with code.** Each workflow issue updates its section of
  the spec and of the [user guide](../guide/policy-repository.md) to
  what actually shipped. Conventional Commits, release-please versions.

## Risks

| Risk | Mitigation |
|---|---|
| Cold toolchain build makes every caller run slow | Cache keyed on version; prebuilt archives (.18) |
| Keyless signing from a nested reusable workflow has a different identity than today's job | .3 adds the GitHub extension flags; .2's self-test verifies a nested signature before any target depends on it |
| AgentCore or Google API behaviour differs from the docs (as the number conversion did) | Measure in the sandbox before relying on it; record with `bd remember`; refuse rather than guess |
| Terraform ordering cannot express every restrictive-first step | .8 adds dependencies; where that is not enough, the apply job runs two targeted applies (revocations, then grants) |
| Teams need targets one at a time | Each target workflow is independent; `authz-check.yml` works with no target deployed |

# Probe: emitted Lake Formation data lake settings on a live account (`authztools-cw1`)

**Date:** 2026-12-14 · **Region:** us-east-1 · **Account:** the dev sandbox (redacted)
**Result files:** [`results.json`](results.json), [`baseline.json`](baseline.json)
**Reproduce:** `AWS_PROFILE=<sandbox> uv run --with boto3 python3 probe.py` (needs `tools/install-toolchain` and `tools/install-iac`)

## Question

`translate lakeformation` emits `aws_lakeformation_data_lake_settings`
(Terraform) and `AWS::LakeFormation::DataLakeSettings` (CloudFormation) to
set the data lake admins and stop the IAMAllowedPrincipals default for new
databases and tables (hole class 8a.1). Do the emitted resources do that
on a real account, and what happens on delete or destroy?

## Method

The account already had changed settings: three admins (the SSO admin
role and two SageMaker service roles) and the fresh-account defaults
(`IAM_ALLOWED_PRINCIPALS: ALL` for new databases and tables). The probe:

1. saves these settings (`baseline.json`);
2. deploys the settings resource exactly as emitted for the reference
   plan, with the admin list set to the account's existing admins, so a
   successful deploy removes no admin. It does this as a CloudFormation
   stack with `MutationType: REPLACE` (as first emitted), then `APPEND`,
   then with Terraform apply;
3. records `GetDataLakeSettings` after each deploy and each delete or
   destroy;
4. restores the saved settings after every scenario and again at the end.

The final state equalled the baseline, and no stack was left behind.

## Findings

| Scenario | Deploy | Defaults after deploy | After delete / destroy |
|---|---|---|---|
| CloudFormation, `REPLACE` | **fails** (`ROLLBACK_COMPLETE`) | unchanged | unchanged |
| CloudFormation, `APPEND` | succeeds | **unchanged** (still IAMAllowedPrincipals) | **every admin removed** |
| Terraform | succeeds | **cleared** | **every admin removed** |

1. **`REPLACE` cannot be created on an account whose settings have ever
   changed:** "a MutationType REPLACE resource can only be created when the
   settings are in their default state". The first emitted template could
   not deploy to this account, nor to most real ones.
2. **`APPEND` merges.** Empty `CreateDatabaseDefaultPermissions` and
   `CreateTableDefaultPermissions` lists change nothing, so CloudFormation
   cannot clear the IAMAllowedPrincipals defaults.
3. **Deleting an `APPEND` resource removed all three admins,** including
   the two the stack never added.
4. **Terraform is authoritative.** Apply sets exactly the listed admins and,
   with no `create_*_default_permissions` blocks, empties both default
   lists. Destroy removes every admin (the defaults stay empty).

## What changed in the emitters

- CloudFormation: `MutationType: APPEND` with only `Admins`, and
  `DeletionPolicy: Retain` / `UpdateReplacePolicy: Retain`, so a stack
  delete cannot wipe the admins.
- Terraform: `lifecycle { prevent_destroy = true }` on the settings
  resource. Terraform still replaces the admin list with the plan's: list
  every admin the account needs (for example SageMaker service roles) in
  `lakeformation.yaml`'s `admins`.
- `revoke-iam-allowed-principals.sh` first clears the default permissions
  (read, edit both lists, write back; every other setting is kept), then
  revokes the existing grants. It is the only path that clears the
  defaults under CloudFormation.

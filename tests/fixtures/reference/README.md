# Reference policy fixtures

Copied from the Cedar and Dogwood spikes (`spikes/policy-language/cedar/policy/`,
`spikes/policy-language/cedar/verify/I1_pii.cedar`,
`spikes/policy-language/dogwood/policy/`) so tests do not depend on the
spike directories.

| File | What |
|---|---|
| `schema.cedarschema`, `policies.cedar`, `entities.json` | reference source policy |
| `schema.json` | the same schema in Cedar JSON form (`cedar translate-schema`), for `--schema-format json` |
| `I1_pii.cedar` | I1 envelope: a PII column is readable only with `pii_access` |
| `defects/no_pii_forbid.cedar` | seeded defect: `P3` removed, so I1 is refuted |
| `defects/X*/policies.cedar` | the Cedar spike's seeded source defects (`spikes/policy-language/cedar/defects/`); the counterexample corpus |
| `lakeformation-emitted/` | golden Terraform, CloudFormation and revoke script for the reference plan (`AUTHZTOOLS_UPDATE_GOLDEN=1` rewrites them) |
| `lakeformation.yaml` | Lake Formation translation inputs: tags, permissions, row filter |
| `defects/Y1/account.yaml`, `defects/Y2/account.yaml` | seeded LF target defects: IAMAllowedPrincipals left on (8a.1), S3 access bypassing LF (8a.3) |
| `defects/X5/entities.json` | seeded data defect X5: `Table::"hr.compensation_bands"` has no classification (lint L4) |
| `envelopes/*.cedar` | invariant envelopes I2, I7, R1, and the generated I3 residual (`spikes/policy-language/cedar/results/generated/`) |
| `policies.dw`, `dogwood.cedarschema` | Cedar + Dogwood temporal policy (AgentCore namespace) |

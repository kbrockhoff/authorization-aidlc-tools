# Lake Formation: users in a shared role (authztools-ngl.2)

Users assume one IAM role per analyst group, as in lakehouse feature 004.
Their attributes (`department`, `clearance`, `pii_access`) arrive as IdP
session tags, so the snapshot lists roles and catalog resources, and users
only as fixtures. `lakeformation.yaml` sets `role_type: Role` and declares
each session tag with its trusted source.

- `alice` and `bob` share `sales_analyst`; `carol` is a `finance_analyst`.
- Public tables are granted to every analyst role. The `finance_analyst`
  role reads finance tables up to internal without any attribute, so that
  grant is unconditioned. Reads that depend on `clearance` or `pii_access`
  are not granted (fail closed) and show as completeness gaps.
- The tests widen the plan with an S3 bypass for `sales_analyst`. Every
  fixture user may read what it exposes, yet I6 refutes it: the proof covers
  every session-tag value, not just the fixtures.

# lakehouse-tenants fixture

Tenant and zone isolation for `translate lakehouse-abac` (authztools-ngl.7).
Databases carry `tenant` and `zone`, bound to the lakehouse isolation labels
in `lakehouse.yaml`. The source policy has no tenant concept, so it allows
globex and raw-zone data too; the acme mappings grant only acme's
consumption zone, and the "never cross-tenant" invariant is proved on them.
`cross_tenant.cedar` takes the tenant from a principal attribute (a session
tag), which lint L10 refuses.

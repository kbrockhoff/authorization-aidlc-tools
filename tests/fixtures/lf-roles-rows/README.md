# lf-roles-rows fixture

Lake Formation row filters with users in a shared IAM role
(authztools-ngl.12). `sales.orders` has a region column:

- `us_analyst` reads every table, but only the US rows of regional ones
  (`US.rows`, a role-level constraint): one data cells filter for the
  role on `sales.orders`, `region IN ('US')`.
- `global_analyst` reads everything, every row: a plain table grant.
- `partner` reads public data, but on regional tables only the rows of
  its users' `regions`, a session tag. No static filter expresses that,
  so `sales.orders` is not granted to the role (fail closed); its other
  public tables are.

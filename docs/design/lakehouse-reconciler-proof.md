# Proving the lakehouse reconciler's grants

Status: authztools-ngl.10 (terraform-aws-lakehouse 004 integration
analysis, discrepancy D10); aligned with the released reconciler of
terraform-aws-lakehouse v0.6.0 in authztools-1tm.

## The gap

Under `method: native_grant` the lakehouse module does not make the grants
itself. A per-tenant reconciler Lambda reads `desired.json` (rendered by the
module from the tenant's native mappings) and the live table and column
LF-tags, and makes conditioned named-resource grants on the matching tables'
columns.
So the attested tfvars file is not the grant set Lake Formation enforces,
and I6 (lakehouse model + bindings => source) says nothing about grants on
tables created after the plan.

## The model

I6 models a mapping as a *tag-expression grant with a principal-tag
condition*: a session of an eligible role whose tag carries a listed value
may read and describe every table and column whose labels fall in the
mapping's box. Under `native_grant`, "eligible role" means every eligible
principal of every native mapping of the tenant (see below). The
reconciler realises the grants per named table. authztools' reference
(`translate/lakehouse/reconciler.py`) follows the released reconciler
(terraform-aws-lakehouse v0.6.0, `modules/abac-reconciler/src/reconciler.py`)
step for step:

| Released reconciler | authztools reference |
|---|---|
| `effective_labels`: tables inherit database tags, columns inherit table tags | `Table`: the table's labels, and each column's own labels, overriding the table's |
| `matches`: tenant tag and mapping zones; driven label equal to one of the value's translations; `sensitivity_values` (required unless sensitivity is driven) and `domains` as static dimensions; regulation keys `no` unless listed (a driven regulation reaches `yes` and `no`) | `matches`, over lakehouse label names |
| DESCRIBE on each mapping zone's database, conditioned on every tag value | the same grant (the source has no database action, so nothing to compare) |
| SELECT on `TableWithColumns`, one grant per distinct set of columns some tag value selects, conditioned on those values. No DESCRIBE on tables (Lake Formation rejects a conditioned one) | the same grants |
| grantee `<account>:IAMPrincipals`; condition: `hasTag("lakehouse:abac-eligible:<tenant>") && ["true"].contains(...)`, the mapped tag, each `require_session_tags` key in order, values sorted and de-duplicated, then `"lakehouse-abac:<tenant>" == "lakehouse-abac:<tenant>"` | `condition()`, with the reconciler's quoting |

`tests/test_lakehouse_reconciler.py` runs the released `desired_grants`
(vendored in `tests/fixtures/lakehouse-reconciler/`) against the reference
on every combination of labels, zones and tenant membership, for mappings
driven by domain, sensitivity and regulation, and requires the same grant
set. Replace the vendored file when the module changes.

### One eligibility tag per tenant

The reconciler grants to `IAMPrincipals`, so a grant reaches any principal
whose role carries the tenant's eligibility tag. The module puts every
native mapping's eligible principals under that one tag. So a native
mapping reaches every eligible principal of every native mapping of the
tenant (the generated ones and the hand-written ones in the account
state), not only its own `eligible_principals`. authztools models it that
way, and keeps a generated mapping only if the source allows it for all of
them. A mapping the source allows only some eligible roles is not granted
(fail closed), and is reported as a completeness gap.

`attribute_role` mappings have no reconciler: the module makes them as
LF-TBAC grants with Terraform, which is what the model already says.

## The proof

`translate lakehouse-abac` (and the report) run the reference on the
**label lattice**: one synthetic table per combination of database and
table label values, with one column per combination of column label
values. That is every table the reconciler could ever see, not just the
snapshot's. The grants, rendered as Cedar named-resource permits for every
eligible role (principal-tag conditions read as the session attributes
they encode; column SELECT over-approximated as every mapped action on the
columns and their table), are evaluated against the lakehouse model for:

- every eligible role;
- every combination of declared session-tag values, and absent optional
  tags;
- every mapped action, on every synthetic table and column.

The domain is finite by construction (the label vocabulary and the
declared tag values), so the enumeration is complete: assurance
`exhaustive`. The result is in `reconciler-proof.json` and the report
property `RECON.<target>`:

- **holds** when the reconciler allows nothing the model denies. With I6
  (model => source), the reconciler's output never allows more than the
  source.
- **violated** when it does, with counterexamples
  (`target-exceeds-source`). The tfvars file is then withheld.
- Requests the model allows but the reconciler does not (for example a
  table none of whose columns match gets no SELECT) are fail-closed and
  only counted (`narrower`).

Rows are read through table grants in both, so they are not compared
separately. The proof covers the plan's mappings and the account state's
native mappings, as the reconciler sees them together.

## desired.json

The module renders `desired.json` into the reconciler package. authztools
does not write that file, but checks it:

- `authztools lakehouse desired --plan lakehouse/ [--account-state …]`
  writes the part of the file the proofs depend on: the version, the
  tenant, its eligibility tag, and exactly the proved `native_grant`
  mappings (the plan's and the account state's), as the module renders
  them.
- `authztools lakehouse check-desired --plan lakehouse/ --desired
  desired.json [--account-state …]` fails (exit 1) on a plan whose proofs
  did not all pass (I6, tenant isolation, the reconciler proof), another
  tenant or eligibility tag, an unproved mapping, a missing one, or a
  changed one. Mappings are compared on the fields the module renders
  (`session_tag_key`, `label`, `values`, `zones`, `eligible_principals`,
  `sensitivity_values`, `regulations`, `domains`, `require_session_tags`,
  `row_filter`), with its defaults: omitted zones are the tenant's. Give it
  the same account state as `desired` when the tenant has `native_grant`
  mappings outside the plan; without it they count as unproved. Other
  keys (catalog ids, LF-tag keys, name prefix) are not checked.
- With `desired: <path>` on a `lakehouse-abac` report target, the report
  runs the same check (a mismatch is an error finding, so the verdict
  fails) and lists the file, copied into the bundle, as an attested
  subject. The lakehouse pipeline verifies it before packaging the
  reconciler, as it does the tfvars file.


## Trust base

`T-LH-RECON.<target>`, unvalidated:

- the deployed reconciler is the released one the differential test runs
  (terraform-aws-lakehouse v0.6.0), and its AWS calls grant and revoke
  what `desired_grants` computes;
- exactly the native mappings' eligible principals carry the tenant's
  eligibility tag, as a role tag no session can set (the module's
  `abac-eligible-check` warns when a role drifts);
- Lake Formation evaluates the condition as Cedar string equality on
  session tags (sandbox S1);
- row filters (RLS policies attached to every eligible principal) only
  narrow the rows a grant reaches; authztools emits none.

The live tags matching the catalog's labels is the data binding I6
already assumes (`T-LHBIND`).

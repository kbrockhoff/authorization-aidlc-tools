# Proving the lakehouse reconciler's grants

Status: authztools-ngl.10 (terraform-aws-lakehouse 004 integration
analysis, discrepancy D10).

## The gap

Under `method: native_grant` the lakehouse module does not make the grants
itself. A per-tenant reconciler Lambda reads `desired.json` (rendered by the
module from the tenant's native mappings) and the live table and column
LF-tags, and makes one conditioned named-resource grant per matching table.
So the attested tfvars file is not the grant set Lake Formation enforces,
and I6 (lakehouse model + bindings => source) says nothing about grants on
tables created after the plan.

## The model

I6 models a mapping as a *tag-expression grant with a principal-tag
condition*: a session of an eligible role whose tag carries a listed value
may read and describe every table and column whose labels fall in the
mapping's box. The reconciler realises the same grant per named table:

| Step (004 plan) | authztools reference (`translate/lakehouse/reconciler.py`) |
|---|---|
| 3. effective table and column LF-tags | `Table`: the table's labels (database labels inherited), and each column's own labels, overriding the table's |
| 3. tag values the table matches | `matches`: driven label among the value's translations; sensitivity, domains, zones within the static dimensions; data labelled yes for a regulation only if listed; the tenant term |
| 4. DESCRIBE on the table (R2) | one grant per eligible principal, conditioned on the matching tag values |
| 4. SELECT on `TableWithColumns` (R4) | one grant per distinct set of matching columns, conditioned on the tag values that select it |
| condition (R1) and ownership (R5) | `context.iam.principalTags.hasTag("K") && [...].contains(context.iam.principalTags.getTag("K"))` per tag (driving tag, then `require_session_tags`), ending with `"lakehouse-abac:<tenant>" == "lakehouse-abac:<tenant>"` |

`attribute_role` mappings have no reconciler: the module makes them as
LF-TBAC grants with Terraform, which is what the model already says.

## The proof

`translate lakehouse-abac` (and the report) run the reference on the
**label lattice**: one synthetic table per combination of database and
table label values, with one column per combination of column label
values. That is every table the reconciler could ever see, not just the
snapshot's. The grants, rendered as Cedar named-resource permits
(principal-tag conditions read as the session attributes they encode),
are evaluated against the lakehouse model for:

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
separately. The proof covers the plan's mappings; mappings from the
account state follow the same algorithm.

## desired.json

The module renders `desired.json` into the reconciler package. authztools
does not write that file, but checks it:

- `authztools lakehouse desired --plan lakehouse/ [--account-state …]`
  writes the mapping part the file must carry: the tenant, and exactly the
  proved `native_grant` mappings (the plan's and the account state's), in
  tfvars shape.
- `authztools lakehouse check-desired --plan lakehouse/ --desired
  desired.json [--account-state …]` fails (exit 1) on a plan whose proofs
  did not all pass (I6, tenant isolation, the reconciler proof), another
  tenant, an unproved mapping, a missing one, or a changed one. Give it
  the same account state as `desired` when the tenant has `native_grant`
  mappings outside the plan; without it they count as unproved. Other
  keys (databases, catalog ids, tag keys) are not checked.
- With `desired: <path>` on a `lakehouse-abac` report target, the report
  runs the same check (a mismatch is an error finding, so the verdict
  fails) and lists the file, copied into the bundle, as an attested
  subject. The lakehouse pipeline verifies it before packaging the
  reconciler, as it does the tfvars file.

This needs the module to render `desired.json` with `tenant` and a
`mappings` object keyed by mapping name.

## Trust base

`T-LH-RECON.<target>`, unvalidated:

- the reconciler implements the algorithm as the reference does. Its unit
  tests and the 004 equivalence harness should compare it with
  `desired_grants`;
- Lake Formation evaluates the condition as Cedar string equality on
  session tags (sandbox S1).

The live tags matching the catalog's labels is the data binding I6
already assumes (`T-LHBIND`).

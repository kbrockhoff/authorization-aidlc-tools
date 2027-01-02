---
status: accepted
date: 2026-12-30
decision-makers: Kevin Brockhoff
supersedes: the authztools-f78 decision "authztools stays the single Lake Formation authority in lakehouse accounts"
---

# ADR-0004: Lakehouse Accounts: authztools Owns the Policy, the Lakehouse Module Enforces It

## Context and Problem Statement

`authztools translate lakeformation` writes Lake Formation resources
directly: LF-Tag keys, tag assignments, tag-expression grants, data
cells filters and data lake settings. Accounts built with
`terraform-aws-lakehouse` already have a complete Lake Formation access
system:

- data lake settings;
- an LF-Tag vocabulary (`<prefix>-tenant-*`, `-zone`, `-sensitivity`,
  `-reg-*`, `-domain`, ...) and fail-closed database labels;
- persona grants and row filters;
- tables in S3 Tables catalogs.

The two collide. In `authztools-f78` (2026-12-24, from dpspec research
R6), we decided that authztools stays the **single Lake Formation
authority** and adapts its output to the module (f78.1 to f78.6).

Lakehouse feature 004 (ABAC from IdP session tags) changes the picture.
In 004:

- many users assume one shared IAM role, for example a data analyst role
  per S3 Tables namespace;
- per-user attributes such as `department` and `employee_id` arrive as
  IdP-asserted session tags;
- the module and a reconciler Lambda create the ABAC grants: attribute
  roles, and named grants with principal-tag conditions.

The integration analysis
(`terraform-aws-lakehouse` `specs/004-abac-session-tags/authztools-integration.md`,
commit 2725aa4; released in terraform-aws-lakehouse v0.6.0) lists the conflicts. D1 (who writes Lake Formation
resources), D2 (where the mappings are written) and D12 (the f78 items)
need a decision before either side builds anything.

Who owns what in a lakehouse account?

## Decision Drivers

- **One writer per Lake Formation resource.** Two tools writing tags,
  grants or settings in the same account undo each other. The measured
  data lake settings behaviour shows how badly
  (bd memory `lakeformation-datalakesettings-measured`).
- **One source of truth for access rules.** Rules live in Cedar, in git,
  and are linted and proved. A hand-written `attribute_mappings` tfvars
  file would be a second, unchecked source.
- **Never fail open (G5).** Whatever the module does with our output
  must be inside the proof, or reported as an assumption.
- **No runtime policy decision point (intent §5).** The reconciler is
  the module's code, not ours.

## Considered Options

1. **Keep f78: authztools is the single Lake Formation authority.**
   authztools adapts its output to the module's vocabulary and settings.
   But it would also have to create the attribute roles, their trust
   policies and the reconciler that 004 needs. That means rebuilding the
   module inside authztools.
2. **authztools is the policy authority; the module enforces.**
   authztools writes no Lake Formation resources in lakehouse accounts.
   It compiles the policy into the module's inputs and proves them
   against a model of what the module will grant.
3. **Both write.** Rejected: there would be two writers, and the proof
   could not cover the union.

## Decision

Option 2.

- **Two Lake Formation target kinds.**
  - `kind: lakeformation` (today) is for accounts **without**
    `terraform-aws-lakehouse`. It writes Lake Formation resources
    directly, as now.
  - `kind: lakehouse-abac` (new, `authztools-ngl.4`) is for lakehouse
    accounts. It generates the module's inputs: the `attribute_mappings`
    tfvars JSON (`tenants/<tenant>.abac.auto.tfvars.json`) and the
    reconciler's `native_grant` desired-state spec. It writes nothing
    else.
- **Never apply `translate lakeformation` output to a lakehouse
  account.** The module and its reconciler are the only writers of
  Lake Formation tags, grants, filters and settings there.
- **Generated, not hand-written.** When a policy repository owns a
  tenant, its `attribute_mappings` come only from `authztools`. Hand
  edits are a second source of truth (D2). The deployment pipeline
  checks that the tfvars file is an attested subject of the signed
  report bundle (`authztools-ngl.11`).
- **The proof covers what the module grants.**
  - I6 for `lakehouse-abac` models the module's grant semantics (tenant
    term, zones, sensitivity, regulation, domain).
  - The reconciler's algorithm is proved once, as a tag-expression
    grant with a principal-tag condition (`authztools-ngl.10`,
    [design](../design/lakehouse-reconciler-proof.md)).
  - Module persona grants and reconciler-owned grants join the account
    state, and drift treats them as owned (`authztools-ngl.9`).
- **Principals are users in a role** (`authztools-ngl.2`). The IAM role
  is a group-like entity, and user attributes are session tags declared
  with their trusted source (`authztools-ngl.3`). This applies to both
  target kinds.

## Consequences

- f78.1 to f78.5 are not needed for lakehouse accounts: the module owns
  data lake settings, tag keys, tag assignments, catalogs and database
  names. They are deferred. They come back only if direct Lake
  Formation output ever has to share an account with the module, which
  this ADR rules out.
- f78.6 (module grants as account facts) is still needed. It is part
  of `authztools-ngl.9`.
- The lakehouse module needs small amendments: generated mappings (D2),
  conditions on several session attributes (D4: `authztools` emits them
  as a mapping's `require_session_tags`, ANDed into its `native_grant`
  condition), and owned-grant drift semantics (D9). These are tracked in
  `terraform-aws-lakehouse`.
- Until `lakehouse-abac` exists, `authztools` has no supported output
  for lakehouse accounts. The dpspec guidance stays: do not apply
  `authztools` Lake Formation output to a lakehouse account.
- Rules that the module cannot express, such as per-user row filters
  (D6, until lakehouse sandbox S8), writes through session attributes,
  and boolean column gates (D7), are folded closed and reported as
  untranslatable (`authztools-ngl.8`).

## More Information

- Beads: `authztools-ngl` (epic), `authztools-f78`.
- [intent.md](../../intent.md) §13, open question 3 (Lake Formation ABAC
  scope).
- [ADR-0002](0002-target-gaps-and-ownership.md): gaps are reported,
  never silently widened.

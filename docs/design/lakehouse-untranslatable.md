# What `lakehouse-abac` cannot translate, and why

Status: current as of authztools-ngl.13. Figures come from `authztools report`
over the reference data plane,
[`tests/fixtures/lakehouse-reference/`](../../tests/fixtures/lakehouse-reference/)
(the reference rules unchanged, users in shared roles; `domains` (closed
values, including `All`) and `clearance` drive labels, `employment` and
`regions` are condition-only tags).

## How to read this

The `lakehouse-abac` target ([ADR-0004](../adr/0004-lakehouse-policy-authority.md))
compiles Cedar rules into terraform-aws-lakehouse attribute mappings. A
mapping can say only one thing:

> A session of an eligible role whose tag `K` has one of these values may
> SELECT **and** DESCRIBE the tenant's tables and columns whose labels
> (domain, sensitivity, regulations, zone) fall in this box, optionally only
> if other tags have listed values.

Anything a rule says beyond that cannot be expressed. The translator never
widens to approximate it. What it cannot express turns up in one of three
ways:

| Outcome | Where you see it | Effect on the verdict |
|---|---|---|
| **Untranslatable rule** | `targets[].untranslatable` in the report, with reasons and handling | **Fails** until the rule is in `acknowledged` |
| **Lost access** (a completeness gap) | `completeness_gaps` in `lakehouse-plan.json`, and the report's completeness section | None; reported only |
| **Refused configuration** | The translation exits 2, and lint L8, L9 or L10 fails | Nothing is emitted |

In every case access is lost, never added. I6 (SymCC: the mappings imply
the source) is the backstop if the translator itself has a bug.

## 1. Untranslatable rules (each must be acknowledged)

### 1.1 Row filters (lakehouse D6)

**Example:** P4, regional rows:
`forbid … resource is Row when { resource.table has row_region_column } unless { principal.regions.contains(…) }`.

**Why it cannot be translated:**

- A mapping grants a whole table, so a table grant reads every row. The
  module has no row filters for mappings.
- 004 lists attribute-derived row filters as out of scope, and requires that
  no eligible principal is a row-filtered reader.
- Lake Formation data cells filters are thought to be static: they probably
  cannot refer to the caller's principal tags. Nobody has checked that yet;
  it is lakehouse sandbox item **S8**.

**What the translator does:**

- For each label point it also decides read on a row whose attributes are
  unknown.
- If any row might be refused, the table point is not mapped
  (`folded-fail-closed`, reason `platform-limit`).
- A rule counts as a row filter when it reads a row attribute beyond the
  table link, as P4 reads `resource.region`.

**Cost:** P4's trigger, "the table has a region column", is not a label, so
*any* table might have one, and on its own P4 blocks every table read. The
fixture works around this by binding the trigger to a presence label:
`"regulation:regional": {level: table, has: row_region_column}`. Mappings
then leave out regional tables for most sessions.

With `regions` declared as a condition-only tag (closed values `US`, `EU`,
`All`), a session with `Regions=All` passes P4 for every row, so it gets
whole regional tables through mappings that list the `regional` regulation
and require `Regions=All`. `data_engineer` loses nothing. Users who see one
region (`sales_analyst_us`, `sales_analyst_eu`) still lose `sales.orders`
and `sales.customers`, even though P4 would let them read their own rows.

**What would unlock it:** S8 confirming per-value conditioned filter grants
(one filter per value, granted with a tag condition), and a 004 extension
for row filters.

### 1.2 Gates on attributes that are not session tags (lakehouse D7)

**Example:** P3: `forbid … when { resource.pii && !principal.pii_access }`

**Why it cannot be translated:**

- Users in a shared role carry only what the IdP asserts as session tags,
  and a rule reading any other attribute has nothing a mapping can
  condition on.
- A gate can often be declared as a **condition-only tag** (no `drives`,
  authztools-ngl.15): it is then ANDed into conditioned mappings through
  `require_session_tags`. The reference does this for `employment`, so P6
  ("contractors never read confidential data") is translated: confidential
  data is granted only to sessions with `Employment=Employee`.
- `pii_access` gates a *column label* (`pii`) rather than a whole point, in
  the opposite direction: it must *add* PII columns. That needs a mapping
  driven by a regulation, which the translator does not build. In the
  reference it is left undeclared, so P3 stays untranslatable. (`pii_access`
  is a Bool, which has no session-tag encoding yet. Even with one, a
  combination would add only PII-labelled points, which a mapping cannot
  select on their own: it would need a mapping that lists the regulation,
  which the translator does not build.)

**What the translator does:**

- Points whose decision still depends on such an attribute stay unknown and
  are not mapped.
- The rule is reported with reason `end-user-attribute`: a forbid as
  `folded-fail-closed`, a permit as `omitted-permit`.

**Cost:** **PII columns are lost to everyone**, including `hr_partner`, who
has `pii_access = true`.

**What would unlock it:** regulation-driven mappings: `pii_access` would
drive `regulation:pii`. Not built; it needs the module's regulation-label
semantics pinned down.

### 1.3 Writes

**Example:** P5: `permit write … when { principal.can_write && … }`

**Why:** 004 is read-only (FR-008). Mappings grant only SELECT and DESCRIBE.

**What the translator does:** reports the rule as `omitted-permit` with
reason `platform-limit`. Admin forbids such as P7 count as *translated*,
because no write or admin grant exists for them to restrict.

### Effect on the verdict

- With P3, P4 and P5 in `acknowledged`, the reference report **passes**.
  Without them it **fails** with three `untranslatable-unacknowledged`
  reasons.
- Lint L8 flags every read of an undeclared attribute. In the report, L8
  becomes a *warning* only on rules that the lakehouse target folds closed
  **and** that are acknowledged. No grant depends on those attributes, so a
  tag the user sets themselves cannot widen access.

## 2. Lost access that is not a rule-level status

These show up as completeness gaps in the plan. Each one names the role and
tag values it affects; a note already reported for a role is not repeated
for its combinations.

| Gap | Why a mapping cannot express it | Reference count |
|---|---|---|
| **Some rows restricted** | Same as 1.1, counted per role and label point | 27 |
| **Read and describe differ** | A mapping grants SELECT and DESCRIBE together. P3 forbids *read* of PII columns but not *describe*, so a role that may describe them but not read them gets neither | 57 |
| **Depends on an undeclared attribute** (`pii_access`) | Same as 1.2, counted per role and tag value | 21 |
| **Columns only** | Some columns of a table are allowed, but the table's default-label columns are not. A mapping grants a table together with its columns | 0 here |
| **Only data under a regulation** | A rule allows a point only when it is labelled yes for a regulation. A mapping can include regulated data but cannot select it alone | 0 here |
| **Combined tags under `attribute_role`** | An attribute role carries one label value, so `department AND level` needs `native_grant` with `require_session_tags` | 0 here (the reference uses `native_grant`) |
| **More than 64 value combinations** | Each combination of tag values is decided separately, so the translator caps the work | 0 here |
| **"Allows nothing a mapping can express"** | The rule's access is entirely covered by the cases above. Its status is `not-granted` | 0 here |

The snapshot check covers 476 user × action × resource requests in the
reference. **67 requests are allowed by the source but not by the
mappings**, all attributed to the P1 permits. The rules that blocked them
(P3, P4) are listed under section 1 instead. Lost requests by user:

| User | Lost | Mainly |
|---|---|---|
| `sales_analyst_us`, `sales_analyst_eu` | 24 each | `sales.orders` (regional) and `sales.customers` (regional and confidential) |
| `data_engineer` | 0 | (`Regions=All`: whole regional tables) |
| `sales_contractor` | 13 | `sales.orders`, which is internal and readable under the source but regional |
| `hr_partner` | 6 | PII columns of `hr.employees` (`full_name`, `national_id`, `salary`) despite `pii_access` |
| `finance_analyst` | 0 | |

Before condition-only tags (ngl.15), P6 folded confidential data closed for
everyone: 105 requests were lost, including `finance.ledger` and
`hr.employees`. With `employment` alone, 89 were lost; declaring `regions`
too (ngl.13) gave `data_engineer` the regional tables.

**No mapping allows anything the source denies.** That direction is empty,
and I6 proves it symbolically for every session-tag value.

**What survives:** public data in every domain; each domain's internal data
for users whose `Domains` tag includes it; and each domain's confidential
data for users with `Domains` including it, clearance confidential and
`Employment=Employee`; and regional tables, under the same conditions, for
sessions with `Regions=All`. PII columns are never granted, and regional
tables never to single-region sessions.

The reference translates to 20 mappings. Each requires only the tags its
access depends on: for example public regional data requires `Regions=All`
and no `Domains` value.

## 3. Refused configurations (nothing emitted)

| Refused | Why |
|---|---|
| **One tag key per set member** (`encoding: per_member`, e.g. `Domain_sales=true`) | Several keys would drive one label for the same roles, and 004 FR-004 refuses that as an ambiguous derivation. Use closed tag values that each stand for a whole set (`SalesMarketing: [sales, marketing]`). Follow-up: `authztools-ngl.14` |
| **Session tags on Records, decimals, IP addresses, or Sets of other types** | Tags are single strings with no faithful encoding for these. Lint **L9** also fails a rule that reads one |
| **A `Long` tag without `values`** | A rank needs explicit values unless it drives sensitivity, where the sensitivity names map to their ranks |
| **Two tags driving one label** | The module refuses it (FR-004) |
| **Tags that drive a regulation** | `drives` accepts only domain and sensitivity. Regulations are static mapping dimensions |
| **Tags named after, or driving, tenant or zone** | These come from the role and the catalog namespace (FR-003, FR-009). Lint **L10** fails rules such as `principal.tenant == resource.database.tenant` |
| **Labels other than domain, sensitivity, `regulation:<name>`, tenant and zone** | They are outside the module's vocabulary |

## 4. Out of scope by design (not a gap)

- **Other tenants' and zones' data.** If the source allows it, the access
  belongs to another tenant's mappings. The `TENANT.<target>` invariant
  proves the output never reaches it.
- **Anything outside the catalog** (agent-plane rules, gateway tools). Other
  targets cover these.

## 5. What would shrink the list

| Change | Unlocks | Where |
|---|---|---|
| Lakehouse sandbox S8 plus a row-filter extension | Regional rows (P4) for single-region sessions, e.g. US analysts reading US rows | terraform-aws-lakehouse |
| Regulation-driven mappings | PII columns for `pii_access` holders (P3) | Both repos |
| Separate SELECT and DESCRIBE mappings | The 57 read/describe gaps | terraform-aws-lakehouse |
| `authztools-ngl.14` per-member keys, if FR-004 is relaxed | Set membership as one key per member | Both repos |

The module also needs two changes before *any* of this output can be
deployed: it must accept the generated `abac_attribute_mappings` variable,
and it must AND `require_session_tags` into its grant condition (D4).

# Reference Scenario (language-neutral)

Every language spike encodes **this** scenario. Policy rules are labeled
(`P1`, `A2`, …) so that expected decisions, invariants and seeded defects
can refer to them. The organization is fictional.

## 1. Attributes

### Resource attributes (data plane)

| Attribute | Values | Applies to |
|---|---|---|
| `domain` | `sales`, `finance`, `hr` | database (inherited by its tables and columns) |
| `classification` | `public` < `internal` < `confidential` (ordered) | table |
| `pii` | `true`, `false` (default `false`) | column |
| `row_region_column` | column name, or absent | table (marks a table that has row-level filtering) |

### Principal attributes

| Attribute | Values |
|---|---|
| `domains` | set of `domain` values |
| `clearance` | `public`, `internal`, `confidential` |
| `regions` | set of `US`, `EU`, or `ALL` |
| `pii_access` | `true` / `false` |
| `employment` | `employee` / `contractor` |
| `can_write` | `true` / `false` |

## 2. Catalog

| Table | domain | classification | Columns (`*` = pii) | Row filter column |
|---|---|---|---|---|
| `sales.orders` | sales | internal | order_id, customer_id, amount, region, order_date | `region` |
| `sales.customers` | sales | confidential | customer_id, full_name*, email*, region, segment | `region` |
| `finance.revenue_summary` | finance | internal | period, region, revenue | — |
| `finance.ledger` | finance | confidential | entry_id, account, amount, memo | — |
| `hr.org_chart` | hr | public | emp_id, manager_id, department, title | — |
| `hr.employees` | hr | confidential | emp_id, full_name*, national_id*, department, salary* | — |

## 3. Principals (roles)

| Role | domains | clearance | regions | pii_access | employment | can_write |
|---|---|---|---|---|---|---|
| `sales_analyst_us` | sales | confidential | US | false | employee | false |
| `sales_analyst_eu` | sales | confidential | EU | false | employee | false |
| `sales_contractor` | sales | confidential | US | false | contractor | false |
| `finance_analyst` | finance | confidential | ALL | false | employee | false |
| `hr_partner` | hr | confidential | ALL | true | employee | false |
| `data_engineer` | sales, finance, hr | internal | ALL | false | employee | true |
| `employee_viewer` | — | public | ALL | false | employee | false |

`policy_deployer` (the CI deploy role) is an **administrative** principal.
It is not a data principal, and the data rules below never grant it
anything.

## 4. Actions

- Data plane: `read` (SELECT), `describe` (metadata), `write` (INSERT,
  DELETE), `alter`, `drop`, `manage_tags`, `grant`.
- Agent plane: `invoke` on a tool.

## 5. Data-plane rules

- **P1 – Domain read.** `read` and `describe` are allowed when
  `resource.domain ∈ principal.domains` and
  `resource.classification ≤ principal.clearance`.
- **P2 – Public read.** Any principal may `read`/`describe` resources
  classified `public`.
- **P3 – PII columns.** Reading a column with `pii = true` also requires
  `principal.pii_access = true`. Without it, the principal can read the
  table's non-PII columns only.
- **P4 – Regional rows.** On tables with a `row_region_column`, readable
  rows are limited to `row.region ∈ principal.regions`, unless
  `principal.regions = ALL`.
- **P5 – Write.** `write` is allowed when `principal.can_write`,
  `resource.domain ∈ principal.domains`, and
  `resource.classification ≤ internal`. Writing confidential data is
  never allowed.
- **P6 – Contractor exception (deny).** If
  `principal.employment = contractor`, every action on `confidential`
  resources is denied. This overrides P1–P5.
- **P7 – Administration.** No data principal may `alter`, `drop`,
  `manage_tags` or `grant`.
- **P8 – Default deny.** Anything not allowed above is denied.

## 6. Agent-plane rules

The agent `sales_assistant` calls tools on the MCP server `crm` through
an MCP gateway (AgentCore Gateway target `crm`, or a Google Agent
Gateway registered MCP server `crm`). Each call is made **on behalf of**
an end user, whose role is one of the principals above.

| Tool | Parameters | MCP annotations |
|---|---|---|
| `crm.lookup_customer` | `customer_id: string` | `read_only_hint: true` |
| `crm.issue_refund` | `order_id: string`, `amount: number` (USD) | `read_only_hint: false`, `destructive_hint: false` |
| `crm.delete_customer` | `customer_id: string` | `destructive_hint: true` |

- **A0 – Delegation ceiling.** A tool call is allowed only if a rule
  below allows it **and** the end user satisfies that rule. An agent
  never has access that its user lacks.
- **A1 – Lookup.** `invoke crm.lookup_customer` is allowed when the end
  user may `read` `sales.customers` under P1/P6. (Masking PII in the
  response is the data plane's job; see invariant I1.)
- **A2 – Refund.** `invoke crm.issue_refund` is allowed for
  `sales_analyst_us` and `sales_analyst_eu` when `0 < amount ≤ 500`,
  and for `finance_analyst` when `0 < amount ≤ 10000`, in both cases
  only when `employment = employee`. Nobody else may call it. A missing
  `amount` is denied.
  - *Revised 2026-12-12:* the lower bound and the employment condition
    were added after the spikes' solvers found that the original rule
    allowed negative refunds and allowed a contractor holding a sales
    role to refund. Spikes run before this date used the original rule.
- **A3 – Destructive tools.** Any tool with `destructive_hint: true`,
  including `crm.delete_customer`, is denied for every agent.
- **A4 – Default deny.** Any other tool, including tools added to `crm`
  later, is denied.

## 7. Notes for spike authors

- Encode the rules as close to their stated *intent* as the language
  allows. Record every place where you had to approximate.
- P6 and A3 are deny rules. Lake Formation has no deny, so a spike's
  Lake Formation mapping has to show how it narrows grants instead.
- On Google Agent Gateway, rules can't condition on the end user (only
  on the agent identity) or on tool-argument values (see
  `docs/research/gcp-agent-gateway.md`). For Google, A0–A2 are
  **expected to be reported as untranslatable**, unless the spike
  demonstrates one of the compensating designs in intent open question
  #8. A3 (tool-annotation based) and A4 (default deny) are expressible.
  The spike's Google mapping should show the language and IR
  producing that untranslatable report cleanly.
- How the end user's role reaches the gateway differs by platform:
  JWT claims (string tags) on AgentCore, and nothing at egress on
  Google. Record the assumption each spike makes.

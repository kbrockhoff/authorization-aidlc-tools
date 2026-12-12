# Audit report (sample, Cedar spike)

Generated: 2026-12-12T18:28:40+00:00. Unknown or error results count as failures.

## What was verified

| Artifact | SHA-256 |
|---|---|
| `policy/schema.cedarschema` | `2a87ddaaacff8d9b…` |
| `policy/policies.cedar` | `66f4991a91ba521e…` |
| `policy/entities.json` | `5dce5a06547d88f0…` |
| `targets/lakeformation/lf-plan.json` | `f3d1e55322de9e39…` |
| `targets/agentcore/agentcore.cedarschema` | `6f965944aa6e0ed2…` |
| `targets/google/uap-plan.json` | `f16dc71024c68358…` |
| `targets/google/uap-plan_role-class.json` | `3a5fd4e6868c9d95…` |
| `targets/agentcore/policies/A1.cedar` | `64c0d4d71186464d…` |
| `targets/agentcore/policies/A2.finance.cedar` | `c20170399574561a…` |
| `targets/agentcore/policies/A2.sales.cedar` | `a56dad8223d366a2…` |
| `targets/agentcore/policies/A3.cedar` | `bae3f845a1e08f99…` |
| `targets/agentcore/policies/P6.agent.cedar` | `e9c36a5fc5c8b0ea…` |
| `results/generated/I3_residual.cedar` | `ca3e512aff903cc1…` |
| `results/generated/agentcore_all.cedar` | `3067ccacf4a139f4…` |
| `results/generated/agentcore_bridge.cedarschema` | `d3a702feac5db9ca…` |
| `results/generated/agentcore_plus_assumptions.cedar` | `f77745dbc0d52a41…` |
| `results/generated/lf_bindings.cedar` | `fa1f85e97b17cdb6…` |
| `results/generated/lf_model.cedar` | `7cd387199b3d398e…` |
| `results/generated/source_agent_in_bridge.cedar` | `729e0e124e218374…` |
| `verify/I1_pii.cedar` | `d85cd807acb53f1b…` |
| `verify/I2_agent.cedar` | `fa2196627be88097…` |
| `verify/I2_child.cedar` | `52a19a00e6438be5…` |
| `verify/I2_table.cedar` | `7bba8a088cdf2783…` |
| `verify/I7_refund.cedar` | `032a6ae10fdf59dd…` |
| `verify/R1_clearance_child.cedar` | `839639da6e9e2016…` |
| `verify/R1_clearance_table.cedar` | `c1cbb7981539e71c…` |
| `../inputs/expected-decisions.yaml` | `594fa19f109bfbbe…` |
| `../inputs/invariants.md` | `fe4275f42361e9e2…` |

| Tool | Version |
|---|---|
| cedar_cli | cedar-policy-cli 4.15.0 |
| cedar_policy_symcc | 0.9.0 (locked dependency of cedar-policy-cli 4.15.0, feature `analyze`) |
| cvc5 | This is cvc5 version 1.3.1 [git ea1b484 on branch HEAD] |
| python | 3.14.10 |

## Properties

| ID | Property | Result | Assurance |
|---|---|---|---|
| I1 | PII confidentiality (direct path) | proved | proof |
| I2 | Contractor exclusion (direct + agent) | proved | proof |
| I3 | Delegation ceiling for lookup_customer | proved | proof |
| I4 | No destructive agent actions (incl. future tools) | proved | proof |
| I5 | Administration closed | proved | proof |
| I7 | Refund authority: employees in refund roles, 0 < amount <= role limit | proved | proof |
| R1 | Clearance bound on read/describe (declared) | proved | proof |
| I6.lakeformation | LF plan ⊆ source (all attribute values, under bindings) | proved | proof |
| I6.agentcore | AgentCore output ⊆ source (all users/inputs, under claim-encoding assumption) | proved | proof |
| I6.google | UAP plan ⊆ source (finite roles x tools x case inputs) | exhaustive-pass | exhaustive |
| EXPECTED | expected-decisions.yaml | 40/40 pass | tested |

## Assumptions and trust base

- Cedar semantics = cedar-policy 4.15.0 Rust evaluator; SymCC soundness/completeness per Lean proofs (cedar-spec), not re-checked here
- cvc5 1.3.1 result trusted; no proof certificate retained (SymCC CLI emits none)
- Rank encoding: classification/clearance in 0..2 (lint L2/L4); symbolic proofs quantify over ALL Long values
- Rows are modelled as one entity per region value; row filter = partial-eval residual (experimental feature)
- Agent plane: end user propagated as principal (AgentCore OAuthUser JWT claims); claim encoding assumption in results/generated/agentcore_plus_assumptions.cedar
- Tool -> data dependency map (TouchesConfidential, A1 depends_on sales.customers) is hand-maintained
- I4 open set: sentinel 'future' tool actions + lint L3 (permits name tools literally)
- Lake Formation semantics model: union of grants, tag inheritance, full-table grant = all rows (targets/lakeformation/lf-plan.json assumptions)
- Directory/catalog bindings for named roles/tables (results/generated/lf_bindings.cedar)
- Google UAP semantics model: DENY, then ALLOW, default deny; DRY_RUN enforces nothing (python model, exhaustive only)
- Outside the model: network paths, S3 direct access (unless modelled, see Y2), probabilistic controls

## Target equivalence

- Lake Formation: soundness **proved** (SymCC, 6 environments); completeness over 518 catalog requests: gaps []
- AgentCore: soundness **proved** (SymCC over all users/inputs, 6 tool environments incl. future tools)
- Google: soundness **exhaustive-pass** (exhaustive, finite); untranslatable rules:
  - `A1`: condition on end-user attributes (A0); option #8a: accept gap
  - `A2.sales`: condition on tool-argument values (and end user); UAP CEL has no argument attributes
  - `A2.finance`: condition on tool-argument values (and end user); UAP CEL has no argument attributes
  - `P6.agent`: condition on end user; Google egress sees only the agent identity

## Traceability (source rule → targets)

| Source rule | Lake Formation | AgentCore | Google |
|---|---|---|---|
| A1 | 0 grant(s)/filter(s) | A1.cedar | UNTRANSLATABLE: condition on end-user attributes (A0); option #8a: accept gap |
| A2.finance | 0 grant(s)/filter(s) | A2.finance.cedar | UNTRANSLATABLE: condition on tool-argument values (and end user); UAP CEL has no argument attributes |
| A2.sales | 0 grant(s)/filter(s) | A2.sales.cedar | UNTRANSLATABLE: condition on tool-argument values (and end user); UAP CEL has no argument attributes |
| A3 | 0 grant(s)/filter(s) | A3.cedar | [A3] deny destructive tools (annotation-based, covers tools added later); [A3] deny destructive tools by name (belt and braces for 8c.5) |
| P1.table | 27 grant(s)/filter(s) | — | — |
| P2.table | 24 grant(s)/filter(s) | — | — |
| P3 | 5 grant(s)/filter(s) | — | — |
| P4 | 5 grant(s)/filter(s) | — | — |
| P5 | 1 grant(s)/filter(s) | — | — |
| P6.agent | 0 grant(s)/filter(s) | P6.agent.cedar | UNTRANSLATABLE: condition on end user; Google egress sees only the agent identity |

## Effective access (who can do what, and why)

**sales_analyst_us**
- `sales.orders`: read (by P1.table), describe (by P1.table); columns: order_id, customer_id, amount, region, order_date; rows: `region IN ('US')`
- `sales.customers`: read (by P1.table), describe (by P1.table); columns: customer_id, region, segment; rows: `region IN ('US')`
- `hr.org_chart`: read (by P2.table), describe (by P2.table); columns: emp_id, manager_id, department, title
- tool `crm___lookup_customer` (by A1) 
- tool `crm___issue_refund` (by A2.sales) subject to argument conditions

**sales_analyst_eu**
- `sales.orders`: read (by P1.table), describe (by P1.table); columns: order_id, customer_id, amount, region, order_date; rows: `region IN ('EU')`
- `sales.customers`: read (by P1.table), describe (by P1.table); columns: customer_id, region, segment; rows: `region IN ('EU')`
- `hr.org_chart`: read (by P2.table), describe (by P2.table); columns: emp_id, manager_id, department, title
- tool `crm___lookup_customer` (by A1) 
- tool `crm___issue_refund` (by A2.sales) subject to argument conditions

**sales_contractor**
- `sales.orders`: read (by P1.table), describe (by P1.table); columns: order_id, customer_id, amount, region, order_date; rows: `region IN ('US')`
- `hr.org_chart`: read (by P2.table), describe (by P2.table); columns: emp_id, manager_id, department, title

**finance_analyst**
- `finance.revenue_summary`: read (by P1.table), describe (by P1.table); columns: period, region, revenue
- `finance.ledger`: read (by P1.table), describe (by P1.table); columns: entry_id, account, amount, memo
- `hr.org_chart`: read (by P2.table), describe (by P2.table); columns: emp_id, manager_id, department, title
- tool `crm___issue_refund` (by A2.finance) subject to argument conditions

**hr_partner**
- `hr.org_chart`: read (by P1.table/P2.table), describe (by P2.table/P1.table); columns: emp_id, manager_id, department, title
- `hr.employees`: read (by P1.table), describe (by P1.table); columns: emp_id, full_name, national_id, department, salary

**data_engineer**
- `sales.orders`: read (by P1.table), describe (by P1.table), write (by P5); columns: order_id, customer_id, amount, region, order_date
- `finance.revenue_summary`: read (by P1.table), describe (by P1.table), write (by P5); columns: period, region, revenue
- `hr.org_chart`: read (by P2.table/P1.table), describe (by P2.table/P1.table), write (by P5); columns: emp_id, manager_id, department, title

**employee_viewer**
- `hr.org_chart`: read (by P2.table), describe (by P2.table); columns: emp_id, manager_id, department, title

## Counterexamples

None for the reference policy. Seeded defects (see findings.md) produce counterexamples; e.g. results/defects.json.

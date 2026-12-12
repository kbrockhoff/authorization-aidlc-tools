# Authorization verification report (sample)

Generated 2026-12-11T23:14:22+00:00 by the Cerbos language spike. Source digest `f01bb9a4399e9244…`.

## What was verified

| Input | SHA-256 |
|---|---|
| `policies/_schemas/column.json` | `8057c8963c60a441…` |
| `policies/_schemas/mcp_tool.json` | `f5371d33daf77801…` |
| `policies/_schemas/principal.json` | `2c49d01bf6a50c7b…` |
| `policies/_schemas/row.json` | `ec962d2aee6bde5a…` |
| `policies/_schemas/table.json` | `c891ae2d6dd3a053…` |
| `policies/column.yaml` | `2703ccc1d77c3353…` |
| `policies/common_constants.yaml` | `94e25367b97ccb49…` |
| `policies/common_variables.yaml` | `0e68b2a211732a3c…` |
| `policies/mcp_tool.yaml` | `df62c27ca630474a…` |
| `policies/policy_deployer.yaml` | `f5dc95af9e014082…` |
| `policies/row.yaml` | `d13f99b6f274ff4d…` |
| `policies/scenario_test.yaml` | `f090d715843f74d3…` |
| `policies/table.yaml` | `9941868ab9814d97…` |
| `policies/testdata/principals.yaml` | `c129a42f1d35d1e7…` |
| `policies/testdata/resources.yaml` | `c2bdddbd263df333…` |
| `verify/cerbos_z3.py (encoder = IR semantics)` | `c4879efd16f3e1ba…` |
| `targets/agentcore_policies.cedar` | `d281df76bd267d87…` |
| `targets/google_uap.json` | `8d40869ab91f470c…` |
| `targets/google_untranslatable.json` | `f79dbed9b493d60d…` |
| `targets/lakeformation_plan.json` | `43c76ad63d806d8e…` |

Tool versions: cerbos 0.58.0; z3 (python, encoder) 5.5.0; z3 (CLI, re-check) Z3 version 5.4.1 - 64 bit; cedar-policy-cli cedar-policy-cli 4.15.0; dev.cel:verifier 0.15.0 (Maven Central)

## Properties

| ID | Result | Assurance | Solver s | Proof artifacts (re-checked by independent z3) |
|---|---|---|---|---|
| I1 | proved | proof | 0.001 | 1 SMT-LIB files, re-check agrees: True |
| I2 | proved | proof | 0.003 | 4 SMT-LIB files, re-check agrees: True |
| I3 | proved | proof | 0.001 | 1 SMT-LIB files, re-check agrees: True |
| I4 | proved | proof | 0.001 | 2 SMT-LIB files, re-check agrees: True |
| I5 | proved | proof | 0.01 | 4 SMT-LIB files, re-check agrees: True |

Unknown or timeout would be reported as a failure.

## Regression and cross-checks

- **expected_decisions**: 36/36 cases pass on Cerbos PDP 0.58.0
- **encoding_vs_pdp**: 88/88 decisions agree on the 36 cases; 3000/3000 random requests agree
- **plan_resources_equivalence**: 16/16 proved
- **unreachable_rules**: none

## Target equivalence (I6)

- **Lake Formation**: exhaustive (finite catalog snapshot x 7 roles x regions {US,EU,APAC}); sound=True, complete=True over 448 checks.
- **AgentCore (Cedar)**: with ASM-DEC 4dp: proved; without: refuted (counterexample {'principal_id': '', 'tool': 'crm.issue_refund', 'roles': ['finance_analyst'], 'amount': '10000.00009999?', 'cedar_sees': '10000'}); Cedar CLI differential 204/204.
- **Google UAP**: sound=True; scenario agent cases matching 9/12 (the rest are reported gaps).

### Untranslatable rules

| Target | Rule | Reason / handling |
|---|---|---|
| Lake Formation | P7_admin_deny | not translatable as a rule (LF has no deny); realised by never emitting ALTER/DROP/grantable/LF-Tag permissions. Verified by drift check against live grants, data lake admins and IAM lakeformation:* (outside this prototype) |
| Lake Formation | P6_contractor_deny | realised by narrowing: contractor grants omit classification=confidential. Exact only because principal attributes are static per IAM role |
| Lake Formation | P1_describe_column | LF has no column-level DESCRIBE; table DESCRIBE exposes all column names (incl. PII names). Equivalent here because column describe has no P3 condition |
| Lake Formation | P4 on tables added later | data cells filters are per table; a new row_filtered=true table gets no filter until regenerated, and tag grants for restricted principals require row_filtered=false, so it fails closed |
| Google UAP | A1_lookup_customer | principal.attr.domains: end-user attribute: Agent Gateway egress IAM evaluates only the agent identity; expr.<=: construct outside the UAP CEL subset (numeric comparison / map lookup / variable); principal.attr.employment: end-user attribute: Agent Gateway egress IAM evaluates only the agent identity; constants.datasets.sales_customers.classification: construct outside the UAP CEL subset (numeric comparison / map lookup / variable) |
| Google UAP | A2_refund_sales | resource.attr.input.amount: tool-argument value: UAP CEL has no argument attributes; roles ['sales_analyst_us', 'sales_analyst_eu']: end-user roles are not visible at the gateway |
| Google UAP | A2_refund_finance | resource.attr.input.amount: tool-argument value: UAP CEL has no argument attributes; roles ['finance_analyst']: end-user roles are not visible at the gateway |
| Google UAP | A0 delegation ceiling | egress IAM cannot see the end user; delegated-user limits only downstream via 3LO scopes |

## Coverage

- `hr.compensation_bands`: missing properties: 'classification' (PDP denies all access; LF tag grants never match it)

## Assumptions and trust base

- ASM-CERBOS: Cerbos 0.58.0 evaluation semantics as read from internal/ruletable/check.go (per-role deny-overrides, ALLOW from any role wins, principal policies final, erroring rule = no match). Cross-checked on 3000+88 requests, not formally proved
- ASM-SCHEMA: schema.enforcement=reject in every PDP; attribute values conform to policies/_schemas
- ASM-STRICT: proofs use lenient (non-strict) semantics; strictEvaluation only adds DENYs, so deny-shaped properties carry over. Strict mode is role-ORDER dependent (verify/semantics_probe.py)
- ASM-CEL: cel-go semantics for the lint-enforced subset (no macros, no extension functions, no timestamps)
- ASM-PEP-DATA: the data-plane PEP checks table AND every column AND applies the PlanResources row filter; columns inherit domain/classification from the table
- ASM-OBO: agent tools reach data AS the end user through the data-plane PEP (I1 agent path; hole class 8b.7 is out of model)
- ASM-TOOLDATA: tool->dataset manifest {crm.lookup_customer: sales.customers}
- ASM-ANNOT: MCP tool annotations are truthful and normalised by the PEP (8c.5)
- ASM-LF-1..5: Lake Formation grants union; column tag overrides inherited key; tag expression AND-of-ORs; data cells filter semantics; IAMAllowedPrincipals/S3 bypass absent (checked separately: Y1/Y2)
- ASM-CLAIMS: AgentCore OAuthUser tags carry roles/domains/clearance/employment as faithful JSON-text/string claims from a trusted, iss-pinned IdP; sub = principal id
- ASM-DEC: AgentCore converts JSON numbers to decimal truncated to 4 places; soundness of A2 additionally needs tool input amounts with <= 4 decimals (otherwise REFUTED, see target_equivalence.agentcore)
- ASM-GW: one gateway per agent; gateway inventory = {sales_assistant-gw}
- Outside the model: network paths, direct S3/Lambda access, IdP compromise, LLM-evaluated controls

## Traceability (source rule → targets)

| Source rule | Lake Formation | AgentCore | Google |
|---|---|---|---|
| `table.yaml#P1_domain_read` | G1, G2, G3, G4, G7, G8, G9, G10, G13, G14, G15, G16, G18, G19, G20, G21, G22, G23, G24, G25, G26, G27, G28, G29, G31, G32 | n/a (data plane) | n/a (data plane) |
| `table.yaml#P2_public_read` | G1, G2, G3, G4, G7, G8, G9, G10, G13, G14, G15, G16, G18, G19, G20, G21, G22, G23, G24, G25, G26, G27, G28, G29, G31, G32 | n/a (data plane) | n/a (data plane) |
| `table.yaml#P5_write` | G30 | n/a (data plane) | n/a (data plane) |
| `table.yaml#P6_contractor_deny` | G13, G14, G15, G16, G17 | n/a (data plane) | n/a (data plane) |
| `table.yaml#P7_admin_deny` | — | n/a (data plane) | n/a (data plane) |
| `column.yaml#P1_P3_domain_read_column` | G1, G2, G7, G8, G13, G14, G18, G19, G22, G23, G24, G25, G28, G31 | n/a (data plane) | n/a (data plane) |
| `column.yaml#P2_P3_public_read_column` | G1, G2, G7, G8, G13, G14, G18, G19, G22, G23, G24, G25, G28, G31 | n/a (data plane) | n/a (data plane) |
| `column.yaml#P1_describe_column` | — | n/a (data plane) | n/a (data plane) |
| `column.yaml#P6_contractor_deny` | G13, G14, G15, G16, G17 | n/a (data plane) | n/a (data plane) |
| `column.yaml#P7_admin_deny` | — | n/a (data plane) | n/a (data plane) |
| `row.yaml#P1_P4_domain_read_rows` | G1, G2, G5, G6, G7, G8, G11, G12, G13, G14, G17 | n/a (data plane) | n/a (data plane) |
| `row.yaml#P2_P4_public_read_rows` | G1, G2, G5, G6, G7, G8, G11, G12, G13, G14, G17 | n/a (data plane) | n/a (data plane) |
| `row.yaml#P6_contractor_deny` | G13, G14, G15, G16, G17 | n/a (data plane) | n/a (data plane) |
| `mcp_tool.yaml#A1_lookup_customer` | n/a (agent plane) | A1_lookup_customer__crm_lookup_customer__sales_assistant | untranslatable |
| `mcp_tool.yaml#A2_refund_sales` | n/a (agent plane) | A2_refund_sales__crm_issue_refund__sales_assistant | untranslatable |
| `mcp_tool.yaml#A2_refund_finance` | n/a (agent plane) | A2_refund_finance__crm_issue_refund__sales_assistant | untranslatable |
| `mcp_tool.yaml#A3_destructive_deny` | n/a (agent plane) | A3_destructive_deny__crm_delete_customer__sales_assistant | translated |

## Effective access summary

| Principal | Resource / tool | Actions | Columns | Row filter |
|---|---|---|---|---|
| sales_analyst_us | sales.orders | read, describe | order_id, customer_id, amount, region, order_date | region = 'US' |
| sales_analyst_us | sales.customers | read, describe | customer_id, region, segment | region = 'US' |
| sales_analyst_us | hr.org_chart | read, describe | emp_id, manager_id, department, title | — |
| sales_analyst_us | agent sales_assistant -> crm.lookup_customer | invoke | — | — |
| sales_analyst_us | agent sales_assistant -> crm.issue_refund (amount <= 500) | invoke | — | — |
| sales_analyst_eu | sales.orders | read, describe | order_id, customer_id, amount, region, order_date | region = 'EU' |
| sales_analyst_eu | sales.customers | read, describe | customer_id, region, segment | region = 'EU' |
| sales_analyst_eu | hr.org_chart | read, describe | emp_id, manager_id, department, title | — |
| sales_analyst_eu | agent sales_assistant -> crm.lookup_customer | invoke | — | — |
| sales_analyst_eu | agent sales_assistant -> crm.issue_refund (amount <= 500) | invoke | — | — |
| sales_contractor | sales.orders | read, describe | order_id, customer_id, amount, region, order_date | region = 'US' |
| sales_contractor | hr.org_chart | read, describe | emp_id, manager_id, department, title | — |
| finance_analyst | finance.revenue_summary | read, describe | period, region, revenue | — |
| finance_analyst | finance.ledger | read, describe | entry_id, account, amount, memo | — |
| finance_analyst | hr.org_chart | read, describe | emp_id, manager_id, department, title | — |
| finance_analyst | agent sales_assistant -> crm.issue_refund (amount <= 10000) | invoke | — | — |
| hr_partner | hr.org_chart | read, describe | emp_id, manager_id, department, title | — |
| hr_partner | hr.employees | read, describe | emp_id, full_name, national_id, department, salary | — |
| data_engineer | sales.orders | read, describe, write | order_id, customer_id, amount, region, order_date | — |
| data_engineer | finance.revenue_summary | read, describe, write | period, region, revenue | — |
| data_engineer | hr.org_chart | read, describe, write | emp_id, manager_id, department, title | — |
| employee_viewer | hr.org_chart | read, describe | emp_id, manager_id, department, title | — |

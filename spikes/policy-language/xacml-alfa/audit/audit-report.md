# Authorization verification audit report (sample, XACML/ALFA spike)

Generated 2026-12-11T23:10:32+00:00. Unsigned spike artefact. Machine-readable twin: `audit-report.json`.

## 1. What was verified

| Artefact | SHA-256 |
|---|---|
| `alfa/attributes.alfa` | `e8fa39e57100ac1d2641…` |
| `alfa/policy.alfa` | `dee9b63c62ca7286c575…` |
| `xacml/scn.agentPlane.xml` | `aac7da16fc5b6caf9077…` |
| `xacml/scn.dataPlane.xml` | `d46cf31f6fd941ebc60f…` |
| `xacml/scn.main.xml` | `45658cd7bf080b88a60d…` |
| `xacml/scn.root.xml` | `3c2eba1601cf6592757f…` |
| `targets/out/lakeformation/plan.json` | `1ec2568cb9dc07c4c663…` |
| `targets/out/agentcore/exact/policies.cedar` | `6a859971b0c534a8eee8…` |
| `targets/out/agentcore/sound/policies.cedar` | `6712b1ef8ea23e3ddd33…` |
| `targets/out/google/plan.json` | `3f58e5b10b1658c463ec…` |

Tools: a2x 0.1.2 (built from source, GPL-3.0, used as a tool); authzforce-ce-core-pdp-engine 21.0.1; z3 5.5.0; cedar-policy-cli cedar-policy-cli 4.15.0; java openjdk version "21.0.10" 2026-01-20 LTS; encoder smt/xacml_smt.py sha256 69e7356ad759de78

## 2. Properties

| ID | Property | Result | Assurance | Counterexample |
|---|---|---|---|---|
| I1 | No principal with pii_access=false can read a pii=true column (direct path) | **proved** | proof | — |
| I1+ | Same, with pii_access missing treated as false (fail-closed) | **proved** | proof | — |
| I2-direct | No contractor can perform any action on a confidential (classRank=2) data resource | **proved** | proof | — |
| I2-agent | No agent call on behalf of a contractor reaches a tool backed by a confidential resource | **proved** | proof | — |
| I3-lookup | Agent may invoke crm.lookup_customer for u => u may read sales.customers directly (relational, 2 requests) | **proved** | proof | — |
| I3-refund | Agent may invoke crm.issue_refund(x) for u => A2 bound holds for (u.role, x.amount) | **proved** | proof | — |
| I3-closed | Agent permits exist only for crm.lookup_customer and crm.issue_refund | **proved** | proof | — |
| I4 | No invoke of any tool with destructive_hint=true, any tool name (open String), any user/input | **proved** | proof | — |
| I4-open | No invoke of any tool name outside the current manifest (tools added later), any annotations | **proved** | proof | — |
| I5 | No principal can alter/drop/manage_tags/grant on any resource | **proved** | proof | — |
| EXPECTED-36 | expected-decisions.yaml (36 cases) on AuthzForce | **36/36 pass** | tested | — |
| ENCODER-XCHECK | SMT model agrees with AuthzForce | **127/127 case sub-requests; random differential 2000/2000 (root) and 2000/2000 (full 4-valued decision)** | tested | — |

Unknown/timeout would be listed as a failure. None occurred.

## 3. Target equivalence (G5 / I6)

- **Lake Formation**: sound=True, complete=True over 574 cells. Assurance: exhaustive (finite snapshot: 7 roles x 6 tables x 27 columns x 7 actions x region probes US/EU/__OTHER__).
- **AgentCore (deployed variant `sound`)**: sound=True (proof (Z3, open tool-name set, all users/inputs)). Completeness gap: [{"tool": "crm.issue_refund", "amount": "500", "role": "\"sales_analyst_us\"", "clearanceRank": "ABSENT"}] (amount exactly at the bound; see §6). Rejected variant `exact` is UNSOUND: {"tool": "crm.issue_refund", "role": "finance_analyst", "agentId": "sales_assistant", "domains\u220bsales": "False", "amount": "10000.0000999900?", "amount_after_truncation": "10000"}. Cedar CLI cases: 11/12 (sound), 12/12 (exact).
- **Google Agent Gateway**: sound=True (proof (Z3, open tool-name set, any end user)).

### Untranslatable rules (never silently dropped)

| Target | Rule | Status | Reason |
|---|---|---|---|
| Lake Formation | A3 | out of scope | agent-plane rule (tool resource); enforced by AgentCore/Google targets, not Lake Formation |
| Lake Formation | A1 | out of scope | agent-plane rule (tool resource); enforced by AgentCore/Google targets, not Lake Formation |
| Lake Formation | A2sales | out of scope | agent-plane rule (tool resource); enforced by AgentCore/Google targets, not Lake Formation |
| Lake Formation | A2finance | out of scope | agent-plane rule (tool resource); enforced by AgentCore/Google targets, not Lake Formation |
| Lake Formation | A0-A4 | out of scope | agent-plane rules are not Lake Formation concerns (AgentCore/Google targets) |
| AgentCore | — | — | none |
| Google | A3 | FLAG 8c.5 | relies on destructive_hint declared by the MCP server itself; a misdeclared tool escapes A3. A tool-name DENY for known destructive tools is added as defence in depth |
| Google | A1 | UNTRANSLATABLE | conditions on the end user (clearanceRank, domains, employment); Google egress IAM evaluates the agent identity only |
| Google | A2sales | UNTRANSLATABLE | conditions on the end user (role); Google egress IAM evaluates the agent identity only; conditions on tool-argument values (amount); UAP CEL has no argument attributes |
| Google | A2finance | UNTRANSLATABLE | conditions on the end user (role); Google egress IAM evaluates the agent identity only; conditions on tool-argument values (amount); UAP CEL has no argument attributes |
| Google | A0 | UNTRANSLATABLE | delegation ceiling needs the end user's identity at egress; Google has none (intent open question #8) |

## 4. Effective access summary (for access review)

| Principal | Resource | Read columns | Row filter | Other actions |
|---|---|---|---|---|
| sales_analyst_us | sales.orders | order_id, customer_id, amount, region, order_date | region IN ('US') | describe |
| sales_analyst_us | sales.customers | customer_id, region, segment | region IN ('US') | describe |
| sales_analyst_us | hr.org_chart | emp_id, manager_id, department, title | all rows | describe |
| sales_analyst_eu | sales.orders | order_id, customer_id, amount, region, order_date | region IN ('EU') | describe |
| sales_analyst_eu | sales.customers | customer_id, region, segment | region IN ('EU') | describe |
| sales_analyst_eu | hr.org_chart | emp_id, manager_id, department, title | all rows | describe |
| sales_contractor | sales.orders | order_id, customer_id, amount, region, order_date | region IN ('US') | describe |
| sales_contractor | hr.org_chart | emp_id, manager_id, department, title | all rows | describe |
| finance_analyst | finance.revenue_summary | period, region, revenue | all rows | describe |
| finance_analyst | finance.ledger | entry_id, account, amount, memo | all rows | describe |
| finance_analyst | hr.org_chart | emp_id, manager_id, department, title | all rows | describe |
| hr_partner | hr.org_chart | emp_id, manager_id, department, title | all rows | describe |
| hr_partner | hr.employees | emp_id, full_name, national_id, department, salary | all rows | describe |
| data_engineer | sales.orders | order_id, customer_id, amount, region, order_date | all rows | describe, write |
| data_engineer | finance.revenue_summary | period, region, revenue | all rows | describe, write |
| data_engineer | hr.org_chart | emp_id, manager_id, department, title | all rows | describe, write |
| employee_viewer | hr.org_chart | emp_id, manager_id, department, title | all rows | describe |

| End user (via agent sales_assistant; source policy = AgentCore except the amount boundary, §3) | Tools |
|---|---|
| sales_analyst_us | crm.lookup_customer, crm.issue_refund (amount <= 500) |
| sales_analyst_eu | crm.lookup_customer, crm.issue_refund (amount <= 500) |
| sales_contractor | none |
| finance_analyst | crm.issue_refund (amount <= 10000) |
| hr_partner | none |
| data_engineer | none |
| employee_viewer | none |

On Google Agent Gateway no tool is allowed (A0–A2 untranslatable); destructive tools are explicitly denied.

## 5. Traceability (source rule → target artefact)

| Source | Target | Artefact |
|---|---|---|
| A3 | agentcore | `A3__delete_customer` |
| A1 | agentcore | `A1__lookup_customer` |
| A2sales | agentcore | `A2sales__issue_refund` |
| A2finance | agentcore | `A2finance__issue_refund` |
| A3 | google-uap | `A3 (alfa/policy.alfa#A3)` |
| A3 | google-uap | `A3 defence in depth: known destructive tools by name` |
| effective(P1,P2,P3,P4,P6,P8) | lakeformation | `sales_analyst_us:SELECT:{"classification": ["confidential", "internal", "public"], "domain": ["sales"], "pii":` |
| effective(P1,P2,P3,P4,P6,P8) | lakeformation | `sales_analyst_us:SELECT:{"classification": ["public"], "domain": ["finance", "hr"], "pii": ["false"], "row_sco` |
| effective(P1,P2,P6,P8) | lakeformation | `sales_analyst_us:DESCRIBE:{"classification": ["confidential", "internal", "public"], "domain": ["sales"]}` |
| effective(P1,P2,P6,P8) | lakeformation | `sales_analyst_us:DESCRIBE:{"classification": ["public"], "domain": ["finance", "hr"]}` |
| effective(P1,P3,P4,P6) | lakeformation | `sales_analyst_us:SELECT:{"database": "sales", "name": "sales_analyst_us__orders", "table": "orders"}` |
| effective(P1,P3,P4,P6) | lakeformation | `sales_analyst_us:SELECT:{"database": "sales", "name": "sales_analyst_us__customers", "table": "customers"}` |
| effective(P1,P2,P3,P4,P6,P8) | lakeformation | `sales_analyst_eu:SELECT:{"classification": ["confidential", "internal", "public"], "domain": ["sales"], "pii":` |
| effective(P1,P2,P3,P4,P6,P8) | lakeformation | `sales_analyst_eu:SELECT:{"classification": ["public"], "domain": ["finance", "hr"], "pii": ["false"], "row_sco` |
| effective(P1,P2,P6,P8) | lakeformation | `sales_analyst_eu:DESCRIBE:{"classification": ["confidential", "internal", "public"], "domain": ["sales"]}` |
| effective(P1,P2,P6,P8) | lakeformation | `sales_analyst_eu:DESCRIBE:{"classification": ["public"], "domain": ["finance", "hr"]}` |
| effective(P1,P3,P4,P6) | lakeformation | `sales_analyst_eu:SELECT:{"database": "sales", "name": "sales_analyst_eu__orders", "table": "orders"}` |
| effective(P1,P3,P4,P6) | lakeformation | `sales_analyst_eu:SELECT:{"database": "sales", "name": "sales_analyst_eu__customers", "table": "customers"}` |
| effective(P1,P2,P3,P4,P6,P8) | lakeformation | `sales_contractor:SELECT:{"classification": ["internal", "public"], "domain": ["sales"], "pii": ["false"], "row` |
| effective(P1,P2,P3,P4,P6,P8) | lakeformation | `sales_contractor:SELECT:{"classification": ["public"], "domain": ["finance", "hr"], "pii": ["false"], "row_sco` |
| effective(P1,P2,P6,P8) | lakeformation | `sales_contractor:DESCRIBE:{"classification": ["internal", "public"], "domain": ["sales"]}` |
| effective(P1,P2,P6,P8) | lakeformation | `sales_contractor:DESCRIBE:{"classification": ["public"], "domain": ["finance", "hr"]}` |
| effective(P1,P3,P4,P6) | lakeformation | `sales_contractor:SELECT:{"database": "sales", "name": "sales_contractor__orders", "table": "orders"}` |
| effective(P1,P2,P3,P4,P6,P8) | lakeformation | `finance_analyst:SELECT:{"classification": ["confidential", "internal", "public"], "domain": ["finance"], "pii"` |
| effective(P1,P2,P3,P4,P6,P8) | lakeformation | `finance_analyst:SELECT:{"classification": ["public"], "domain": ["hr", "sales"], "pii": ["false"], "row_scope"` |
| effective(P1,P2,P6,P8) | lakeformation | `finance_analyst:DESCRIBE:{"classification": ["confidential", "internal", "public"], "domain": ["finance"]}` |
| effective(P1,P2,P6,P8) | lakeformation | `finance_analyst:DESCRIBE:{"classification": ["public"], "domain": ["hr", "sales"]}` |
| effective(P1,P2,P3,P4,P6,P8) | lakeformation | `hr_partner:SELECT:{"classification": ["confidential", "internal", "public"], "domain": ["hr"], "pii": ["false"` |
| effective(P1,P2,P3,P4,P6,P8) | lakeformation | `hr_partner:SELECT:{"classification": ["public"], "domain": ["finance", "sales"], "pii": ["false", "true"], "ro` |
| effective(P1,P2,P6,P8) | lakeformation | `hr_partner:DESCRIBE:{"classification": ["confidential", "internal", "public"], "domain": ["hr"]}` |
| effective(P1,P2,P6,P8) | lakeformation | `hr_partner:DESCRIBE:{"classification": ["public"], "domain": ["finance", "sales"]}` |
| effective(P1,P2,P3,P4,P6,P8) | lakeformation | `data_engineer:SELECT:{"classification": ["internal", "public"], "domain": ["finance", "hr", "sales"], "pii": [` |
| effective(P1,P2,P6,P8) | lakeformation | `data_engineer:DESCRIBE:{"classification": ["internal", "public"], "domain": ["finance", "hr", "sales"]}` |
| effective(P5,P6,P8) | lakeformation | `data_engineer:INSERT,DELETE:{"classification": ["internal", "public"], "domain": ["finance", "hr", "sales"]}` |
| effective(P1,P2,P3,P4,P6,P8) | lakeformation | `employee_viewer:SELECT:{"classification": ["public"], "domain": ["finance", "hr", "sales"], "pii": ["false"], ` |
| effective(P1,P2,P6,P8) | lakeformation | `employee_viewer:DESCRIBE:{"classification": ["public"], "domain": ["finance", "hr", "sales"]}` |

Lake Formation grants are compiled from the *effective* decision (denies applied), so they trace to the rule set `effective(...)` rather than one rule. Per-grant attribution to individual permit rules is an open item.

## 6. Assumptions and trust base

- a2x 0.1.2 compiles ALFA to XACML faithfully (not verified; we verify the XACML it emits)
- smt/xacml_smt.py models XACML 3.0 semantics correctly for the fragment (evidence: 0 disagreements vs AuthzForce on 127 case sub-requests and 2000 random requests incl. missing attributes)
- and/or follow AuthzForce semantics (False if any argument is False, even after an Indeterminate) - XACML text is ambiguous
- single-valued attributes carry at most one value (PEP/PIP contract)
- integers unbounded in Z3 (AuthzForce caps at 2^31-1); doubles modelled as reals (no NaN/rounding)
- classification/clearance ranks public=0 < internal=1 < confidential=2 supplied by the PIP
- tool annotations supplied from the MCP manifest; tool backend reads data as the end user (no confused deputy, 8b.7)
- LF: LF grants combine as a union; no deny (narrowing only)
- LF: Column LF-Tags inherit from table and database; a column-level assignment overrides the inherited value for that key
- LF: A tag-expression grant applies to a column iff every key in the expression matches the column's effective tags
- LF: Data cells filter: grantee sees only the listed columns and rows satisfying row_filter
- LF: Principal attributes are compiled per IAM role (finite role snapshot); new attribute combinations need recompilation
- LF: Each request evaluated per column / per row-region probe composes to cell-level access: cell readable iff column read Permit AND row read Permit
- AgentCore: End user arrives as AgentCore::OAuthUser; JWT claims role, domains (JSON array), clearance (public|internal|confidential), employment, pii_access, client_id (= agent id) become string tags
- AgentCore: domains claim is a JSON array of plain identifiers, so `like "*\"sales\"*"` is exact membership (values contain no quotes)
- AgentCore: iss is pinned by the gateway's inbound authorizer (not repeated in each policy)
- AgentCore: Tool annotations (destructive_hint) are resolved at compile time from the MCP manifest; a re-annotated or new tool requires recompilation
- AgentCore: JSON number -> Cedar decimal is truncated to 4 decimal places (docs/research/agentcore-policy.md §3.4)
- AgentCore: Engine attached in ENFORCE mode, all policies ACTIVE (checked as target defect Y3)
- Google: Egress default deny; any matching DENY blocks; else any ALLOW (UAP or roles/iap.egressor) permits
- Google: No classic allow policy grants roles/iap.egressor to the agent (checked as drift, 8c.10)
- Google: MCP server crm registered in Agent Registry as name 'crm'; tool names are bare names
- Google: End user's role is NOT visible at egress (no assumption that it is)

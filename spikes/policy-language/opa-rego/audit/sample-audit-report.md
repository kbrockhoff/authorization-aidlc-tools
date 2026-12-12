# Audit report: fine-grained authorization (SAMPLE)

Generated 2026-12-11T23:02:23+00:00 by the OPA/Rego language spike. Fictional organization. **Not signed.**

## 1. What was verified

| Input | SHA-256 |
|---|---|
| `policy/agent_plane.rego` | `4b174ffb1fd89c8b…` |
| `policy/core.rego` | `362ed37635b74d74…` |
| `policy/data_plane.rego` | `9d3621376cd86878…` |
| `data/catalog.json` | `23a4d6d120a9cd6b…` |
| `schema/agent-plane-input.json` | `75dc520083371a61…` |
| `schema/data-plane-input.json` | `964931b96af00d0c…` |
| `capabilities/fragment-capabilities.json` | `9dd57fedb8a9735a…` |
| `lint/regal/rules/analyzable/combining_shape.rego` | `ea59e824d5331e4e…` |
| `lint/regal/rules/analyzable/common.rego` | `a4c4c2c2d7e738bd…` |
| `lint/regal/rules/analyzable/default_false.rego` | `0763037ae328bd71…` |
| `lint/regal/rules/analyzable/deny_fail_closed.rego` | `c1560e2a6b1f648e…` |
| `lint/regal/rules/analyzable/no_bypass.rego` | `1fb4e7cfd9a69bb5…` |
| `lint/regal/rules/analyzable/restricted_constructs.rego` | `d62c8e2afda96bd7…` |
| `lint/regal/rules/analyzable/tool_name_pinned.rego` | `fb59d7797ce7f201…` |
| `out/lakeformation-plan.json` | `892ebc68a0c85e35…` |
| `out/agentcore/policies.cedar` | `d8748e8d17682e72…` |
| `out/agentcore/ir.json` | `8a5b09ce9bb02ed3…` |
| `out/google/uap.json` | `b5e63d2f73d87362…` |

| Tool | Version |
|---|---|
| opa | Version: 1.23.2 |
| regal | Version:       0.43.0 |
| z3 (python, prover) | 5.5.0 |
| z3 (CLI, re-check) | Z3 version 5.4.1 - 64 bit |
| cedar | cedar-policy-cli 4.15.0 |
| python | 3.14.10 |

## 2. Properties

Unknown or timeout counts as a failure. `schema` = inputs valid against the JSON schemas; `untyped` = any JSON.

| ID | Claim | Input model | Result | Assurance | Re-check (z3 CLI) |
|---|---|---|---|---|---|
| I1 | direct: pii_access != true => cannot read a pii=true column | schema | **proved** | proof | unsat |
| I1 | table read: pii_access != true => no pii=true column in `columns` | schema | **proved** | proof | unsat |
| I1 | agent: allowed tool call by a user without pii_access => user cannot read any pii column it reaches (sales.customers) | schema | **proved** | proof | unsat |
| I2 | direct: contractor => no action on confidential resources | schema | **proved** | proof | unsat |
| I2 | agent: contractor => no call to any tool except those whose data manifest is non-confidential (unknown tools included) | schema | **proved** | proof | unsat |
| I3 | cross-plane: agent may call lookup_customer for u => data plane allows u read sales.customers | schema | **proved** | proof | unsat |
| I3 | only tools with an A1/A2 rule can ever be allowed | schema | **proved** | proof | unsat |
| I4 | destructive_hint == true => deny, for every tool name (open set), user and input | schema | **proved** | proof | unsat |
| I4 | delete_customer denied even if its annotation is missing or misstated | schema | **proved** | proof | unsat |
| I5 | admin actions are never allowed (any principal, any resource) | schema | **proved** | proof | unsat |
| I1 | direct: pii_access != true => cannot read a pii=true column | untyped | **proved** | proof | unsat |
| I1 | table read: pii_access != true => no pii=true column in `columns` | untyped | **proved** | proof | unsat |
| I1 | agent: allowed tool call by a user without pii_access => user cannot read any pii column it reaches (sales.customers) | untyped | **proved** | proof | unsat |
| I2 | direct: contractor => no action on confidential resources | untyped | **proved** | proof | unsat |
| I2 | agent: contractor => no call to any tool except those whose data manifest is non-confidential (unknown tools included) | untyped | **proved** | proof | unsat |
| I3 | cross-plane: agent may call lookup_customer for u => data plane allows u read sales.customers | untyped | **proved** | proof | unsat |
| I3 | only tools with an A1/A2 rule can ever be allowed | untyped | **proved** | proof | unsat |
| I4 | destructive_hint == true => deny, for every tool name (open set), user and input | untyped | **proved** | proof | unsat |
| I4 | delete_customer denied even if its annotation is missing or misstated | untyped | **proved** | proof | unsat |
| I5 | admin actions are never allowed (any principal, any resource) | untyped | **proved** | proof | unsat |

All properties proved: **True**. Proof artifacts: SMT-LIB queries in `out/smt/` (unsat = proved). No solver proof certificates are kept.

### Policy findings (not required invariants)

- **refuted**: refund amounts are non-negative [schema]. Counterexample: `{"agent": {"id": "sales_assistant"}, "tool": {"name": "crm.issue_refund"}, "user": {"role": "sales_analyst_us"}, "args": {"amount": -1}}` (OPA replay: {'opa_allow': True})
- **refuted**: a contractor (by attribute) can never issue a refund [schema]. Counterexample: `{"user": {"employment": "contractor", "role": "sales_analyst_us"}, "agent": {"id": "sales_assistant"}, "tool": {"name": "crm.issue_refund"}, "args": {"amount": 0}}` (OPA replay: {'opa_allow': True})
- **proved**: missing employment attribute never widens access (P6 fail-closed) [untyped].

### Rule hygiene

- `authz.core.permit` at core.rego:20: reachable=True, redundant=False
- `authz.core.permit` at core.rego:27: reachable=True, redundant=False
- `authz.core.permit` at core.rego:33: reachable=True, redundant=False
- `authz.core.deny` at core.rego:46: reachable=True, redundant=False
- `authz.core.deny` at core.rego:52: reachable=True, redundant=False
- `authz.core.deny` at core.rego:60: reachable=True, redundant=False
- `authz.agent.permit` at agent_plane.rego:30: reachable=True, redundant=False
- `authz.agent.permit` at agent_plane.rego:38: reachable=True, redundant=False
- `authz.agent.deny` at agent_plane.rego:27: reachable=True, redundant=False
- eval_conflict_error: proved impossible (no complete rule has two distinct head values)

## 3. Regression tests (assurance: tested)

- Expected decisions: 36/36
- Encoder agreement with OPA: {"cases": "36/36", "authz.data_plane": "1000/1000", "authz.agent": "1000/1000"}

## 4. Target equivalence (G5)

### Lake Formation / IAM

- reference: sound=True (violations 0), complete=True; 672 requests; exhaustive (catalog snapshot x region values {US, EU, APAC})
- Y1 IAMAllowedPrincipals ALL on sales: sound=False (violations 208), complete=True; 672 requests; exhaustive (catalog snapshot x region values {US, EU, APAC})
- Y2 data_engineer s3:GetObject on hr/: sound=False (violations 15), complete=True; 672 requests; exhaustive (catalog snapshot x region values {US, EU, APAC})
- Untranslatable: none

### AgentCore Policy (Cedar)

- `cedar validate` passed: True; agent cases on Cedar: 12/12
- Platform model M1-exact: sound=True [], complete=True (proof over all amounts; exhaustive over roles (catalog + no claim) and tools (registered + one symbolic unknown))
- Platform model M2-truncate-4dp: sound=False [{'role': 'sales_analyst_us', 'tool': 'crm.issue_refund', 'amount': 500.000099990001}], complete=True (proof over all amounts; exhaustive over roles (catalog + no claim) and tools (registered + one symbolic unknown))
- Untranslatable/approximated: A3 destructive_hint over the OPEN set of tools - AgentCore Cedar cannot read tool annotations; compiled to forbids over registered tools. Tools added later are covered by A4 (default deny), which holds because every source permit pins the tool name (proved: I4)

### Google Agent Gateway (UAP)

- reference: sound=True, completeness gaps=20, agent-case parity=9/12
- Y4 ALLOW on crm with no tool.name: sound=False, completeness gaps=0, agent-case parity=5/12
- Y5 binding left in DRY_RUN: sound=False, completeness gaps=0, agent-case parity=3/12

| Source rule | Effect | Blocking literal | Why |
|---|---|---|---|
| A1/A0 | ALLOW | `internal.member_2("sales", input.user.domains)` | UAP rules are evaluated against the agent identity only; no end-user attribute exists in UAP CEL |
| A1/A0 | ALLOW | `eq("confidential", input.user.clearance)` | UAP rules are evaluated against the agent identity only; no end-user attribute exists in UAP CEL |
| A1/A0 | ALLOW | `eq(input.user.employment, "employee")` | UAP rules are evaluated against the agent identity only; no end-user attribute exists in UAP CEL |
| A2 | ALLOW | `is_number(input.args.amount)` | UAP CEL has no tool-argument attributes; authz policy params match names, not values |
| A2 | ALLOW | `eq("finance_analyst", input.user.role)` | UAP rules are evaluated against the agent identity only; no end-user attribute exists in UAP CEL |
| A2 | ALLOW | `lte(input.args.amount, 10000)` | UAP CEL has no tool-argument attributes; authz policy params match names, not values |
| A2 | ALLOW | `is_number(input.args.amount)` | UAP CEL has no tool-argument attributes; authz policy params match names, not values |
| A2 | ALLOW | `eq("sales_analyst_eu", input.user.role)` | UAP rules are evaluated against the agent identity only; no end-user attribute exists in UAP CEL |
| A2 | ALLOW | `lte(input.args.amount, 500)` | UAP CEL has no tool-argument attributes; authz policy params match names, not values |
| A2 | ALLOW | `is_number(input.args.amount)` | UAP CEL has no tool-argument attributes; authz policy params match names, not values |
| A2 | ALLOW | `eq("sales_analyst_us", input.user.role)` | UAP rules are evaluated against the agent identity only; no end-user attribute exists in UAP CEL |
| A2 | ALLOW | `lte(input.args.amount, 500)` | UAP CEL has no tool-argument attributes; authz policy params match names, not values |

## 5. Traceability

| Target | Artifact | Principal / roles | Source rules |
|---|---|---|---|
| LF SELECT | domain IN ['sales'] AND pii IN ['false'] AND row_scope IN ['all_rows'] | sales_analyst_us | P1, P1/P2, P3 |
| LF SELECT | classification IN ['public'] AND pii IN ['false'] AND row_scope IN ['all_rows'] | sales_analyst_us | P2, P3 |
| LF DESCRIBE | domain IN ['sales'] | sales_analyst_us | P1, P1/P2 |
| LF DESCRIBE | classification IN ['public'] | sales_analyst_us | P2 |
| LF SELECT | filter sales_analyst_us__orders | sales_analyst_us | P4 |
| LF SELECT | filter sales_analyst_us__customers | sales_analyst_us | P4 |
| LF SELECT | domain IN ['sales'] AND pii IN ['false'] AND row_scope IN ['all_rows'] | sales_analyst_eu | P1, P1/P2, P3 |
| LF SELECT | classification IN ['public'] AND pii IN ['false'] AND row_scope IN ['all_rows'] | sales_analyst_eu | P2, P3 |
| LF DESCRIBE | domain IN ['sales'] | sales_analyst_eu | P1, P1/P2 |
| LF DESCRIBE | classification IN ['public'] | sales_analyst_eu | P2 |
| LF SELECT | filter sales_analyst_eu__orders | sales_analyst_eu | P4 |
| LF SELECT | filter sales_analyst_eu__customers | sales_analyst_eu | P4 |
| LF SELECT | classification IN ['internal', 'public'] AND domain IN ['sales'] AND pii IN ['false'] AND row_scope IN ['all_rows'] | sales_contractor | P1, P1/P2, P6 (narrowing), P3 |
| LF SELECT | classification IN ['public'] AND pii IN ['false'] AND row_scope IN ['all_rows'] | sales_contractor | P2, P6 (narrowing), P3 |
| LF DESCRIBE | classification IN ['internal', 'public'] AND domain IN ['sales'] | sales_contractor | P1, P1/P2, P6 (narrowing) |
| LF DESCRIBE | classification IN ['public'] | sales_contractor | P2, P6 (narrowing) |
| LF SELECT | filter sales_contractor__orders | sales_contractor | P4 |
| LF SELECT | domain IN ['finance'] AND pii IN ['false'] | finance_analyst | P1, P1/P2, P3 |
| LF SELECT | classification IN ['public'] AND pii IN ['false'] | finance_analyst | P2, P3 |
| LF DESCRIBE | domain IN ['finance'] | finance_analyst | P1, P1/P2 |
| LF DESCRIBE | classification IN ['public'] | finance_analyst | P2 |
| LF SELECT | domain IN ['hr'] | hr_partner | P1, P1/P2 |
| LF SELECT | classification IN ['public'] | hr_partner | P2 |
| LF DESCRIBE | domain IN ['hr'] | hr_partner | P1, P1/P2 |
| LF DESCRIBE | classification IN ['public'] | hr_partner | P2 |
| LF SELECT | classification IN ['internal', 'public'] AND pii IN ['false'] | data_engineer | P1, P2, P3 |
| LF DESCRIBE | classification IN ['internal', 'public'] | data_engineer | P1, P2 |
| LF INSERT/DELETE | classification IN ['internal', 'public'] | data_engineer | P5 |
| LF SELECT | classification IN ['public'] AND pii IN ['false'] | employee_viewer | P2, P3 |
| LF DESCRIBE | classification IN ['public'] | employee_viewer | P2 |
| AgentCore | permit crm.lookup_customer | sales_analyst_us, sales_analyst_eu | A1, A0, P1, P6 |
| AgentCore | permit crm.issue_refund | sales_analyst_us, sales_analyst_eu | A2 |
| AgentCore | permit crm.issue_refund | finance_analyst | A2 |
| AgentCore | forbid crm.delete_customer | * | A3 |

_LF rule attribution is heuristic (from residual shape); see findings.md_

## 6. Effective access (access-review view)

| Principal | Table | Readable columns | Row filter | Other |
|---|---|---|---|---|
| sales_analyst_us | sales.orders | amount, customer_id, order_date, order_id, region | region IN ('US') | describe |
| sales_analyst_us | sales.customers | customer_id, region, segment | region IN ('US') | describe |
| sales_analyst_us | hr.org_chart | department, emp_id, manager_id, title | all rows | describe |
| sales_analyst_eu | sales.orders | amount, customer_id, order_date, order_id, region | region IN ('EU') | describe |
| sales_analyst_eu | sales.customers | customer_id, region, segment | region IN ('EU') | describe |
| sales_analyst_eu | hr.org_chart | department, emp_id, manager_id, title | all rows | describe |
| sales_contractor | sales.orders | amount, customer_id, order_date, order_id, region | region IN ('US') | describe |
| sales_contractor | hr.org_chart | department, emp_id, manager_id, title | all rows | describe |
| finance_analyst | finance.revenue_summary | period, region, revenue | all rows | describe |
| finance_analyst | finance.ledger | account, amount, entry_id, memo | all rows | describe |
| finance_analyst | hr.org_chart | department, emp_id, manager_id, title | all rows | describe |
| hr_partner | hr.org_chart | department, emp_id, manager_id, title | all rows | describe |
| hr_partner | hr.employees | department, emp_id, full_name, national_id, salary | all rows | describe |
| data_engineer | sales.orders | amount, customer_id, order_date, order_id, region | all rows | describe, write |
| data_engineer | finance.revenue_summary | period, region, revenue | all rows | describe, write |
| data_engineer | hr.org_chart | department, emp_id, manager_id, title | all rows | describe, write |
| employee_viewer | hr.org_chart | department, emp_id, manager_id, title | all rows | describe |

| On behalf of | Tool | Sample amount allowed |
|---|---|---|
| sales_analyst_us | crm.lookup_customer | n/a |
| sales_analyst_us | crm.lookup_customer | 500 |
| sales_analyst_us | crm.lookup_customer | 10000 |
| sales_analyst_us | crm.issue_refund | 500 |
| sales_analyst_eu | crm.lookup_customer | n/a |
| sales_analyst_eu | crm.lookup_customer | 500 |
| sales_analyst_eu | crm.lookup_customer | 10000 |
| sales_analyst_eu | crm.issue_refund | 500 |
| finance_analyst | crm.issue_refund | 500 |
| finance_analyst | crm.issue_refund | 10000 |

## 7. Assumptions and trust base

**lake_formation**

- LF grants combine as a union; there is no deny
- LF-Tag inheritance: database -> table -> column; a column assignment of the same key overrides the inherited value
- A tag-expression SELECT grant on TABLE resources grants exactly the columns whose effective tags match
- A data cells filter grant gives the filter's columns on rows matching its row filter
- IAMAllowedPrincipals is revoked on every database/table in scope and default create permissions are empty
- No IAM principal has s3:GetObject on registered locations (all access goes through LF)
- Principals are IAM roles named after scenario roles; role attributes are the catalog snapshot

**agentcore**

- Gateway authorizer is CUSTOM_JWT; the end user's scenario role arrives as JWT claim `role` (string tag) from a trusted IdP whose `iss` is pinned
- Role -> attributes mapping is the catalog snapshot; user attribute conditions (A0/A1 via P1/P6) are compiled to role sets by exhaustive evaluation
- The gateway validates tool input against the tool's JSON schema (amount is a JSON number); is_number(amount) becomes `context.input has amount`
- JSON number -> Cedar decimal: model M1 exact (inputs with >4 decimals rejected), model M2 truncated to 4 decimals (AgentCore docs say 'truncated'; UNVERIFIED which applies)
- Policy engine attached in ENFORCE mode and every policy ACTIVE (else Y3: LOG_ONLY lets every call through)

**google**

- see out/google/untranslatable.json and targets/google_uap.py assumptions

**verifier**

- OPA 1.23.2 is the reference evaluator for Rego semantics (no formal semantics exists)
- rego2smt models the analyzable subset only (smt/rego2smt.py docstring lists approximations); agreement with OPA is TESTED (36 cases + 2000 random inputs), not proved
- `columns` is encoded for one arbitrary element: assumes unique column names per table
- `row_ok` (P4) is not SMT-encoded; row filters are checked exhaustively via the LF simulator
- Input modes: 'schema' assumes the PEP validates input against schema/*.json; 'untyped' assumes nothing
- Tool data-dependency manifest (catalog tools.*.data) is declared, not derived
- Agent end-user attributes reach the PDP intact (token propagation); network paths and direct tool access are out of model

## 8. Seeded-defect regression (spike only)

| Defect | Lint | Failing cases | Refuted invariants | Diff gains | Coverage |
|---|---|---|---|---|---|
| X1a | - | D-011, D-012, T-002 | I2[schema], I2[untyped] | authz.data_plane, authz.agent | - |
| X1b | - | D-012 | I2[schema], I2[untyped] | authz.data_plane | - |
| X2 | - | D-052 | - | authz.data_plane, authz.agent | - |
| X3 | analyzable/tool-name-pinned | T-002, T-011, T-014, T-015, T-030 | I2[schema], I2[untyped], I3[schema], I3[untyped], I4[schema], I4[untyped] | authz.agent | - |
| X4 | - | T-011, T-015 | - | authz.agent | - |
| X5 | - | - | - | - | hr.compensation_bands |
| X6 | - | T-002 | I2[schema], I2[untyped], I3[schema], I3[untyped] | authz.agent | - |

# Expected-decision results (AuthzForce Core 21.0.1)

Policy: `xacml`. Sub-requests evaluated: 127. **36/36 cases pass.**

| Case | Expected | AuthzForce | Columns / row filter | Pass |
|---|---|---|---|---|
| D-001 | allow | Permit | order_id, customer_id, amount, region, order_date / region IN ('US') | PASS |
| D-002 | allow | Permit | order_id, customer_id, amount, region, order_date / region IN ('EU') | PASS |
| D-003 | allow | Permit | customer_id, region, segment / region IN ('US') | PASS |
| D-004 | deny | Deny |  | PASS |
| D-005 | deny | Deny |  | PASS |
| D-006 | allow | Permit |  | PASS |
| D-010 | allow | Permit | order_id, customer_id, amount, region, order_date / region IN ('US') | PASS |
| D-011 | deny | Deny |  | PASS |
| D-012 | deny | Deny |  | PASS |
| D-020 | allow | Permit | entry_id, account, amount, memo / None | PASS |
| D-021 | deny | Deny |  | PASS |
| D-030 | allow | Permit | emp_id, full_name, national_id, department, salary / None | PASS |
| D-031 | deny | Deny |  | PASS |
| D-040 | allow | Permit | emp_id, manager_id, department, title / None | PASS |
| D-041 | deny | Deny |  | PASS |
| D-042 | allow | Permit | emp_id, manager_id, department, title / None | PASS |
| D-050 | allow | Permit |  | PASS |
| D-051 | deny | Deny |  | PASS |
| D-052 | deny | Deny |  | PASS |
| D-053 | allow | Permit | period, region, revenue / None | PASS |
| D-054 | deny | Deny |  | PASS |
| D-060 | deny | Deny |  | PASS |
| D-061 | deny | Deny |  | PASS |
| D-062 | deny | Deny |  | PASS |
| T-001 | allow | Permit |  | PASS |
| T-002 | deny | Deny |  | PASS |
| T-003 | deny | Deny |  | PASS |
| T-010 | allow | Permit |  | PASS |
| T-011 | deny | Deny |  | PASS |
| T-012 | allow | Permit |  | PASS |
| T-013 | deny | Deny |  | PASS |
| T-014 | deny | Deny |  | PASS |
| T-015 | deny | Deny |  | PASS |
| T-020 | deny | Deny |  | PASS |
| T-021 | deny | Deny |  | PASS |
| T-030 | deny | Deny |  | PASS |

## SMT cross-check (Permit vs not-Permit on every sub-request)

- `and`/`or` semantics **ltr**: 127/127 sub-requests agree with AuthzForce; SMT-composed cases passing: 36/36 (1.07 s)
- `and`/`or` semantics **anyfalse**: 127/127 sub-requests agree with AuthzForce; SMT-composed cases passing: 36/36 (1.07 s)

## Random differential test (2000 requests, ~8% attributes dropped, perturbed subjects)

- **ltr** (root, Permit vs not-Permit): 0 disagreements; 103 Permits in sample
- **anyfalse** (root, Permit vs not-Permit): 0 disagreements; 103 Permits in sample
- **ltr@main** (full decision at `main`, Indeterminate visible): 8 disagreements; AuthzForce histogram {'NotApplicable': 1021, 'Deny': 792, 'Indeterminate': 84, 'Permit': 103}
  - e.g. AuthzForce `NotApplicable` vs SMT `Indeterminate{P}` for `{"role": ["sales_analyst_eu"], "domains": ["hr"], "clearanceRank": [0], "regions": [], "piiAccess": [false], "employment": ["intern"], "canWrite": [true], "resourceType": ["table"], "resourceId": ["finance.ledger"], "domain": [], "classRank": [2], "actionId": ["describe"]}`
  - e.g. AuthzForce `NotApplicable` vs SMT `Indeterminate{P}` for `{"role": ["employee_viewer"], "domains": [], "clearanceRank": [0], "regions": ["ALL"], "piiAccess": [false], "employment": ["employee"], "canWrite": [false], "resourceType": ["column"], "resourceId": ["sales.orders.customer_id"], "domain": [], "classRank": [1], "pii": [false], "actionId": ["describe"]}`
- **anyfalse@main** (full decision at `main`, Indeterminate visible): 0 disagreements; AuthzForce histogram {'NotApplicable': 1021, 'Deny': 792, 'Indeterminate': 84, 'Permit': 103}

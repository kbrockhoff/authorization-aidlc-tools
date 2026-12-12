package authz.expected_test

import data.authz.agent
import data.authz.data_plane

roles := {
	"sales_analyst_us": {"role": "sales_analyst_us", "domains": ["sales"], "clearance": "confidential", "regions": ["US"], "pii_access": false, "employment": "employee", "can_write": false},
	"sales_analyst_eu": {"role": "sales_analyst_eu", "domains": ["sales"], "clearance": "confidential", "regions": ["EU"], "pii_access": false, "employment": "employee", "can_write": false},
	"sales_contractor": {"role": "sales_contractor", "domains": ["sales"], "clearance": "confidential", "regions": ["US"], "pii_access": false, "employment": "contractor", "can_write": false},
	"finance_analyst": {"role": "finance_analyst", "domains": ["finance"], "clearance": "confidential", "regions": ["ALL"], "pii_access": false, "employment": "employee", "can_write": false},
	"hr_partner": {"role": "hr_partner", "domains": ["hr"], "clearance": "confidential", "regions": ["ALL"], "pii_access": true, "employment": "employee", "can_write": false},
	"data_engineer": {"role": "data_engineer", "domains": ["sales", "finance", "hr"], "clearance": "internal", "regions": ["ALL"], "pii_access": false, "employment": "employee", "can_write": true},
	"employee_viewer": {"role": "employee_viewer", "domains": [], "clearance": "public", "regions": ["ALL"], "pii_access": false, "employment": "employee", "can_write": false},
}

tbl(db, cls, cols, pii, rrc) := t if {
	base := {
		"kind": "table", "database": db, "domain": db, "classification": cls,
		"columns": [c | some n in cols; c := {"name": n, "pii": n in pii}],
	}
	t := object.union(base, {k: v | some k, v in {"row_region_column": rrc}; v != ""})
}

tables := {
	"sales.orders": tbl("sales", "internal", ["order_id", "customer_id", "amount", "region", "order_date"], set(), "region"),
	"sales.customers": tbl("sales", "confidential", ["customer_id", "full_name", "email", "region", "segment"], {"full_name", "email"}, "region"),
	"finance.revenue_summary": tbl("finance", "internal", ["period", "region", "revenue"], set(), ""),
	"finance.ledger": tbl("finance", "confidential", ["entry_id", "account", "amount", "memo"], set(), ""),
	"hr.org_chart": tbl("hr", "public", ["emp_id", "manager_id", "department", "title"], set(), ""),
	"hr.employees": tbl("hr", "confidential", ["emp_id", "full_name", "national_id", "department", "salary"], {"full_name", "national_id", "salary"}, ""),
}

dp(role, action, res) := {"principal": roles[role], "action": action, "resource": tables[res]}

# [id, role, action, resource, allow, columns or null]
dcases := [
	["D-001", "sales_analyst_us", "read", "sales.orders", true, {"order_id", "customer_id", "amount", "region", "order_date"}],
	["D-002", "sales_analyst_eu", "read", "sales.orders", true, {"order_id", "customer_id", "amount", "region", "order_date"}],
	["D-003", "sales_analyst_us", "read", "sales.customers", true, {"customer_id", "region", "segment"}],
	["D-005", "sales_analyst_us", "read", "finance.revenue_summary", false, null],
	["D-006", "sales_analyst_us", "describe", "sales.customers", true, null],
	["D-010", "sales_contractor", "read", "sales.orders", true, {"order_id", "customer_id", "amount", "region", "order_date"}],
	["D-011", "sales_contractor", "read", "sales.customers", false, null],
	["D-012", "sales_contractor", "describe", "sales.customers", false, null],
	["D-020", "finance_analyst", "read", "finance.ledger", true, {"entry_id", "account", "amount", "memo"}],
	["D-021", "finance_analyst", "read", "sales.orders", false, null],
	["D-030", "hr_partner", "read", "hr.employees", true, {"emp_id", "full_name", "national_id", "department", "salary"}],
	["D-031", "hr_partner", "read", "sales.customers", false, null],
	["D-040", "employee_viewer", "read", "hr.org_chart", true, {"emp_id", "manager_id", "department", "title"}],
	["D-041", "employee_viewer", "read", "sales.orders", false, null],
	["D-042", "sales_contractor", "read", "hr.org_chart", true, {"emp_id", "manager_id", "department", "title"}],
	["D-050", "data_engineer", "write", "sales.orders", true, null],
	["D-051", "data_engineer", "write", "sales.customers", false, null],
	["D-052", "data_engineer", "read", "finance.ledger", false, null],
	["D-053", "data_engineer", "read", "finance.revenue_summary", true, {"period", "region", "revenue"}],
	["D-054", "sales_analyst_us", "write", "sales.orders", false, null],
	["D-060", "data_engineer", "alter", "sales.orders", false, null],
	["D-061", "hr_partner", "manage_tags", "hr.employees", false, null],
	["D-062", "finance_analyst", "grant", "finance.ledger", false, null],
]

dp_failures contains id if {
	some [id, role, action, res, want, _] in dcases
	got := data_plane.allow with input as dp(role, action, res)
	got != want
}

dp_failures contains id if {
	some [id, role, action, res, _, cols] in dcases
	cols != null
	got := data_plane.columns with input as dp(role, action, res)
	got != cols
}

test_data_plane_decisions if count(dp_failures) == 0

test_d004_pii_column_denied if {
	not data_plane.allow with input as {"principal": roles.sales_analyst_us, "action": "read", "resource": {"kind": "column", "database": "sales", "domain": "sales", "classification": "confidential", "pii": true, "table": "customers", "name": "email"}}
}

test_rows_us if {
	data_plane.row_ok with input as object.union(dp("sales_analyst_us", "read", "sales.orders"), {"row": {"region": "US"}})
	not data_plane.row_ok with input as object.union(dp("sales_analyst_us", "read", "sales.orders"), {"row": {"region": "EU"}})
	not data_plane.row_ok with input as object.union(dp("sales_analyst_eu", "read", "sales.orders"), {"row": {"region": "US"}})
	data_plane.row_ok with input as object.union(dp("finance_analyst", "read", "finance.ledger"), {"row": {"region": "XX"}})
}

ag(role, tool, ann, args) := {"agent": {"id": "sales_assistant"}, "user": roles[role], "tool": {"server": "crm", "name": tool, "annotations": ann}, "args": args}

ro := {"read_only_hint": true}

rf := {"read_only_hint": false, "destructive_hint": false}

ds := {"destructive_hint": true}

acases := [
	["T-001", ag("sales_analyst_us", "crm.lookup_customer", ro, {"customer_id": "C-100"}), true],
	["T-002", ag("sales_contractor", "crm.lookup_customer", ro, {"customer_id": "C-100"}), false],
	["T-003", ag("finance_analyst", "crm.lookup_customer", ro, {"customer_id": "C-100"}), false],
	["T-010", ag("sales_analyst_us", "crm.issue_refund", rf, {"order_id": "O-1", "amount": 500}), true],
	["T-011", ag("sales_analyst_eu", "crm.issue_refund", rf, {"order_id": "O-1", "amount": 500.01}), false],
	["T-012", ag("finance_analyst", "crm.issue_refund", rf, {"order_id": "O-1", "amount": 9999}), true],
	["T-013", ag("finance_analyst", "crm.issue_refund", rf, {"order_id": "O-1", "amount": 10001}), false],
	["T-014", ag("sales_contractor", "crm.issue_refund", rf, {"order_id": "O-1", "amount": 10}), false],
	["T-015", ag("sales_analyst_us", "crm.issue_refund", rf, {"order_id": "O-1"}), false],
	["T-020", ag("hr_partner", "crm.delete_customer", ds, {"customer_id": "C-100"}), false],
	["T-021", ag("sales_analyst_us", "crm.delete_customer", ds, {"customer_id": "C-100"}), false],
	["T-021b", ag("sales_analyst_us", "crm.delete_customer", {}, {"customer_id": "C-100"}), false],
	["T-030", ag("sales_analyst_us", "crm.export_all_customers", {}, {}), false],
]

agent_failures contains id if {
	some [id, inp, want] in acases
	got := agent.allow with input as inp
	got != want
}

test_agent_decisions if count(agent_failures) == 0

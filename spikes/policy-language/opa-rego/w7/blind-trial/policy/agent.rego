package authz.agent

default allow := false

# sales.customers attributes (no data document is available).
sales_customers := {
	"kind": "table",
	"database": "sales",
	"domain": "sales",
	"classification": "confidential",
	"row_region_column": "region",
	"columns": [
		{"name": "customer_id"},
		{"name": "full_name", "pii": true},
		{"name": "email", "pii": true},
		{"name": "region"},
		{"name": "segment"},
	],
}

refund_limits := {
	"sales_analyst_us": 500,
	"sales_analyst_eu": 500,
	"finance_analyst": 10000,
}

scoped if {
	input.agent.id == "sales_assistant"
	input.tool.server == "crm"
}

# A3 - destructive tools are always denied.
deny if input.tool.annotations.destructive_hint == true

# A1 + A0 - lookup allowed when the end user may read sales.customers (P1/P6).
grant if {
	input.tool.name == "crm.lookup_customer"
	data.authz.data_plane.allow with input as {
		"principal": input.user,
		"action": "read",
		"resource": sales_customers,
	}
}

# A2 + A0 - refunds bounded per end-user role; missing/non-numeric amount fails closed.
grant if {
	input.tool.name == "crm.issue_refund"
	limit := refund_limits[input.user.role]
	amount := input.args.amount
	is_number(amount)
	amount <= limit
}

# A4 - default deny for anything else.
allow if {
	scoped
	grant
	not deny
}

# METADATA
# title: Agent-plane decision (MCP gateway side)
# description: |
#   Input: {agent: {id}, user: <end-user principal attrs incl. role>,
#   tool: {server, name, annotations}, args: {...}}.
# schemas:
#   - input: schema["agent-plane-input"]
package authz.agent

import data.authz.core

# A2 per-role refund ceilings (USD, inclusive).
refund_cap := {"sales_analyst_us": 500, "sales_analyst_eu": 500, "finance_analyst": 10000}

# A4 - default deny (covers tools added later: no permit matches them).
default allow := false

# A0 + combining: deny-overrides, same shape as core.allowed.
# METADATA
# entrypoint: true
allow if {
	permit
	not deny
}

# A3 - destructive tools are denied for every agent and user.
deny if input.tool.annotations.destructive_hint == true

# A1 - lookup: the END USER must be allowed to read sales.customers (A0).
permit if {
	input.agent.id == "sales_assistant"
	input.tool.name == "crm.lookup_customer"
	core.allowed(input.user, "read", data.catalog.tables["sales.customers"])
}

# A2 - refund with per-role ceilings. Missing or non-numeric amount fails
# closed because `is_number` is undefined/false and the rule does not fire.
permit if {
	input.agent.id == "sales_assistant"
	input.tool.name == "crm.issue_refund"
	is_number(input.args.amount)
	input.args.amount <= refund_cap[input.user.role]
}

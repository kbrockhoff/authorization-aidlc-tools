"""Seeded source defects X1-X6 as exact text mutations of the reference
policy (or the catalog for X5). Each entry: (file, old, new)."""

X1A_OLD = '''# P6 - Contractor exception: every action on confidential resources.
deny(p, _, r) if {
	not p.employment == "employee"
	r.classification == "confidential"
}
'''

MUTATIONS = {
    "X1a": {"desc": "Remove the contractor exception (P6)",
            "edits": [("policy/core.rego", X1A_OLD, "")]},
    "X1b": {"desc": "Apply P6 only to `read`, not `describe`",
            "edits": [("policy/core.rego", X1A_OLD, X1A_OLD.replace("deny(p, _, r) if {\n", "deny(p, a, r) if {\n\ta == \"read\"\n"))]},
    "X2": {"desc": "P1 clearance comparison becomes 'any clearance'",
           "edits": [("policy/core.rego", "\trank[r.classification] <= rank[p.clearance]\n", "")]},
    "X3": {"desc": "Add permit: agents may invoke any crm tool for sales roles (no tool-name restriction)",
           "edits": [("policy/agent_plane.rego", "# A1 - lookup:",
                      '''# X3 - "agents may invoke any crm tool for sales roles"
permit if {
	input.agent.id == "sales_assistant"
	input.tool.server == "crm"
	"sales" in input.user.domains
}

# A1 - lookup:''')]},
    "X4": {"desc": "Drop the amount bound from A2 for sales roles",
           "edits": [("policy/agent_plane.rego", "# A1 - lookup:",
                      '''# X4 - sales roles: no amount bound
permit if {
	input.agent.id == "sales_assistant"
	input.tool.name == "crm.issue_refund"
	input.user.role in {"sales_analyst_us", "sales_analyst_eu"}
}

# A1 - lookup:''')]},
    "X5": {"desc": "Add table hr.compensation_bands with NO classification",
           "catalog": {"hr.compensation_bands": {"kind": "table", "database": "hr", "domain": "hr",
                                                 "columns": [{"name": "grade"}, {"name": "salary_min"}, {"name": "salary_max"}]}}},
    "X6": {"desc": "lookup_customer permitted for any principal with sales in domains (ignores P6)",
           "edits": [("policy/agent_plane.rego",
                      '\tcore.allowed(input.user, "read", data.catalog.tables["sales.customers"])\n',
                      '\t"sales" in input.user.domains\n')]},
}

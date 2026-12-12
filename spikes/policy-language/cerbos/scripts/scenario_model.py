"""Scenario data (spikes/policy-language/inputs/scenario.md §2, §3, §6) as
Cerbos request fixtures. Single source for the test generator, the PDP
runner, the Z3 cross-check and the target mappers."""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SPIKE = os.path.dirname(HERE)
INPUTS = os.path.normpath(os.path.join(SPIKE, "..", "inputs"))
POLICIES = os.path.join(SPIKE, "policies")
CERBOS = os.path.join(SPIKE, ".tools", "cerbos-0.58.0", "cerbos")

# table -> (domain, classification, columns, pii columns, row_region_column)
CATALOG = {
    "sales.orders": ("sales", "internal",
                     ["order_id", "customer_id", "amount", "region", "order_date"], [], "region"),
    "sales.customers": ("sales", "confidential",
                        ["customer_id", "full_name", "email", "region", "segment"],
                        ["full_name", "email"], "region"),
    "finance.revenue_summary": ("finance", "internal", ["period", "region", "revenue"], [], None),
    "finance.ledger": ("finance", "confidential", ["entry_id", "account", "amount", "memo"], [], None),
    "hr.org_chart": ("hr", "public", ["emp_id", "manager_id", "department", "title"], [], None),
    "hr.employees": ("hr", "confidential",
                     ["emp_id", "full_name", "national_id", "department", "salary"],
                     ["full_name", "national_id", "salary"], None),
}

def _p(domains, clearance, regions, pii, employment, can_write):
    return {"domains": domains, "clearance": clearance, "regions": regions,
            "pii_access": pii, "employment": employment, "can_write": can_write}

PRINCIPALS = {
    "sales_analyst_us": _p(["sales"], "confidential", ["US"], False, "employee", False),
    "sales_analyst_eu": _p(["sales"], "confidential", ["EU"], False, "employee", False),
    "sales_contractor": _p(["sales"], "confidential", ["US"], False, "contractor", False),
    "finance_analyst": _p(["finance"], "confidential", ["ALL"], False, "employee", False),
    "hr_partner": _p(["hr"], "confidential", ["ALL"], True, "employee", False),
    "data_engineer": _p(["sales", "finance", "hr"], "internal", ["ALL"], False, "employee", True),
    "employee_viewer": _p([], "public", ["ALL"], False, "employee", False),
    # administrative principal; attributes give it nothing on their own
    "policy_deployer": _p([], "public", ["ALL"], False, "employee", False),
}

# MCP tools on server crm: annotations normalised by the PEP (both hints present)
TOOLS = {
    "crm.lookup_customer": {"read_only_hint": True, "destructive_hint": False},
    "crm.issue_refund": {"read_only_hint": False, "destructive_hint": False},
    "crm.delete_customer": {"read_only_hint": False, "destructive_hint": True},
    # added later, no rule; annotations as the server declares them
    "crm.export_all_customers": {"read_only_hint": True, "destructive_hint": False},
}
AGENT = "sales_assistant"


def principal(role):
    return {"id": role, "roles": [role], "attr": PRINCIPALS[role]}


def table_res(name):
    d, c, _, _, rrc = CATALOG[name]
    return {"kind": "table", "id": name,
            "attr": {"domain": d, "classification": c, "row_filtered": rrc is not None}}


def column_res(table, col):
    d, c, _, pii, _ = CATALOG[table]
    return {"kind": "column", "id": f"{table}.{col}",
            "attr": {"domain": d, "classification": c, "pii": col in pii}}


def row_res(table, region=None):
    d, c, _, _, rrc = CATALOG[table]
    attr = {"domain": d, "classification": c, "row_filtered": rrc is not None}
    if region is not None:
        attr["region"] = region
    return {"kind": "row", "id": f"{table}#{region or '*'}", "attr": attr}


def tool_res(tool, inp):
    return {"kind": "mcp_tool", "id": tool,
            "attr": {"server": tool.split(".")[0], "agent": AGENT,
                     "annotations": dict(TOOLS[tool]), "input": dict(inp)}}


def resolve_data_resource(name):
    """'sales.customers' -> table, 'sales.customers.email' -> column."""
    parts = name.split(".")
    if len(parts) == 3:
        return column_res(".".join(parts[:2]), parts[2])
    return table_res(name)


def load_cases():
    import yaml
    with open(os.path.join(INPUTS, "expected-decisions.yaml")) as f:
        doc = yaml.safe_load(f)
    return doc["data_plane"], doc["agent_plane"]

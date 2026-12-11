"""Reference scenario data (scenario.md) shared by request generation, SMT checks
and target translators. Single source so every component agrees."""

RANK = {"public": 0, "internal": 1, "confidential": 2}
RANK_NAME = {v: k for k, v in RANK.items()}

# XACML categories / attribute ids (must match alfa/attributes.alfa)
SUBJ = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
INTER = "urn:oasis:names:tc:xacml:1.0:subject-category:intermediary-subject"
RES = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource"
ACT = "urn:oasis:names:tc:xacml:3.0:attribute-category:action"
TIN = "urn:example:scn:attribute-category:tool-input"

XS = "http://www.w3.org/2001/XMLSchema#"
STR, INT, BOOL, DBL = XS + "string", XS + "integer", XS + "boolean", XS + "double"

# name -> (category, attribute id, datatype, multi-valued?)
ATTRS = {
    "role": (SUBJ, "urn:example:scn:subject:role", STR, False),
    "domains": (SUBJ, "urn:example:scn:subject:domains", STR, True),
    "clearanceRank": (SUBJ, "urn:example:scn:subject:clearance-rank", INT, False),
    "regions": (SUBJ, "urn:example:scn:subject:regions", STR, True),
    "piiAccess": (SUBJ, "urn:example:scn:subject:pii-access", BOOL, False),
    "employment": (SUBJ, "urn:example:scn:subject:employment", STR, False),
    "canWrite": (SUBJ, "urn:example:scn:subject:can-write", BOOL, False),
    "agentId": (INTER, "urn:example:scn:agent:id", STR, False),
    "actionId": (ACT, "urn:oasis:names:tc:xacml:1.0:action:action-id", STR, False),
    "resourceId": (RES, "urn:oasis:names:tc:xacml:1.0:resource:resource-id", STR, False),
    "resourceType": (RES, "urn:example:scn:resource:type", STR, False),
    "domain": (RES, "urn:example:scn:resource:domain", STR, False),
    "classRank": (RES, "urn:example:scn:resource:classification-rank", INT, False),
    "pii": (RES, "urn:example:scn:resource:pii", BOOL, False),
    "rowRegion": (RES, "urn:example:scn:resource:row-region", STR, False),
    "toolName": (RES, "urn:example:scn:resource:tool-name", STR, False),
    "destructiveHint": (RES, "urn:example:scn:resource:tool-destructive-hint", BOOL, False),
    "amount": (TIN, "urn:example:scn:tool-input:amount", DBL, False),
}
BY_KEY = {(c, i): n for n, (c, i, _, _) in ATTRS.items()}

ROLES = {
    "sales_analyst_us": dict(domains=["sales"], clearance="confidential", regions=["US"], pii_access=False, employment="employee", can_write=False),
    "sales_analyst_eu": dict(domains=["sales"], clearance="confidential", regions=["EU"], pii_access=False, employment="employee", can_write=False),
    "sales_contractor": dict(domains=["sales"], clearance="confidential", regions=["US"], pii_access=False, employment="contractor", can_write=False),
    "finance_analyst": dict(domains=["finance"], clearance="confidential", regions=["ALL"], pii_access=False, employment="employee", can_write=False),
    "hr_partner": dict(domains=["hr"], clearance="confidential", regions=["ALL"], pii_access=True, employment="employee", can_write=False),
    "data_engineer": dict(domains=["sales", "finance", "hr"], clearance="internal", regions=["ALL"], pii_access=False, employment="employee", can_write=True),
    "employee_viewer": dict(domains=[], clearance="public", regions=["ALL"], pii_access=False, employment="employee", can_write=False),
}

# table -> (domain, classification, [(column, pii)], row filter column)
CATALOG = {
    "sales.orders": ("sales", "internal", [("order_id", False), ("customer_id", False), ("amount", False), ("region", False), ("order_date", False)], "region"),
    "sales.customers": ("sales", "confidential", [("customer_id", False), ("full_name", True), ("email", True), ("region", False), ("segment", False)], "region"),
    "finance.revenue_summary": ("finance", "internal", [("period", False), ("region", False), ("revenue", False)], None),
    "finance.ledger": ("finance", "confidential", [("entry_id", False), ("account", False), ("amount", False), ("memo", False)], None),
    "hr.org_chart": ("hr", "public", [("emp_id", False), ("manager_id", False), ("department", False), ("title", False)], None),
    "hr.employees": ("hr", "confidential", [("emp_id", False), ("full_name", True), ("national_id", True), ("department", False), ("salary", True)], None),
}

# Region values used to extract row filters. "__OTHER__" stands for every value
# not named in the policy, so "all three permitted" really means "no filter".
REGION_PROBES = ["US", "EU", "__OTHER__"]

DATA_ACTIONS = ["read", "describe", "write", "alter", "drop", "manage_tags", "grant"]
ADMIN_ACTIONS = ["alter", "drop", "manage_tags", "grant"]

AGENT = "sales_assistant"
MCP_TARGET = "crm"
# tool -> annotations (None = not in the manifest, i.e. a tool added later)
TOOLS = {
    "crm.lookup_customer": dict(read_only_hint=True, destructive_hint=False, params={"customer_id": "string"}, required=["customer_id"]),
    "crm.issue_refund": dict(read_only_hint=False, destructive_hint=False, params={"order_id": "string", "amount": "number"}, required=["order_id", "amount"]),
    "crm.delete_customer": dict(read_only_hint=False, destructive_hint=True, params={"customer_id": "string"}, required=["customer_id"]),
}
# Data resource each tool touches (used for I1/I2 agent paths and I3).
TOOL_BACKING = {"crm.lookup_customer": ("sales.customers", "read"), "crm.issue_refund": ("sales.orders", "write-like")}


def subject_attrs(role):
    r = ROLES[role]
    return {
        "role": [role],
        "domains": list(r["domains"]),
        "clearanceRank": [RANK[r["clearance"]]],
        "regions": list(r["regions"]),
        "piiAccess": [r["pii_access"]],
        "employment": [r["employment"]],
        "canWrite": [r["can_write"]],
    }


def table_attrs(table):
    dom, cls, _cols, _row = CATALOG[table]
    return {"resourceType": ["table"], "resourceId": [table], "domain": [dom], "classRank": [RANK[cls]]}


def column_attrs(table, col):
    dom, cls, cols, _row = CATALOG[table]
    pii = dict(cols)[col]
    return {"resourceType": ["column"], "resourceId": [f"{table}.{col}"], "domain": [dom], "classRank": [RANK[cls]], "pii": [pii]}


def tool_attrs(tool):
    a = {"resourceType": ["tool"], "resourceId": [tool], "toolName": [tool]}
    if tool in TOOLS:
        a["destructiveHint"] = [TOOLS[tool]["destructive_hint"]]
    return a

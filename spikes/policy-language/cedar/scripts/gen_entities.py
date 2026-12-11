#!/usr/bin/env python3
"""Generate Cedar entity data (catalog + principals) for the reference
scenario. Output: policy/entities.json.

The catalog and principals are transcribed from
spikes/policy-language/inputs/scenario.md §2-§3. Ranks: public=0,
internal=1, confidential=2.
"""
import json
import sys
from pathlib import Path

RANK = {"public": 0, "internal": 1, "confidential": 2}

# table -> (classification, columns, pii columns, row filter column)
CATALOG = {
    "sales.orders": ("internal", ["order_id", "customer_id", "amount", "region", "order_date"], [], "region"),
    "sales.customers": ("confidential", ["customer_id", "full_name", "email", "region", "segment"], ["full_name", "email"], "region"),
    "finance.revenue_summary": ("internal", ["period", "region", "revenue"], [], None),
    "finance.ledger": ("confidential", ["entry_id", "account", "amount", "memo"], [], None),
    "hr.org_chart": ("public", ["emp_id", "manager_id", "department", "title"], [], None),
    "hr.employees": ("confidential", ["emp_id", "full_name", "national_id", "department", "salary"], ["full_name", "national_id", "salary"], None),
}

# role -> (domains, clearance, regions, pii_access, employment, can_write)
PRINCIPALS = {
    "sales_analyst_us": (["sales"], "confidential", ["US"], False, "employee", False),
    "sales_analyst_eu": (["sales"], "confidential", ["EU"], False, "employee", False),
    "sales_contractor": (["sales"], "confidential", ["US"], False, "contractor", False),
    "finance_analyst": (["finance"], "confidential", ["ALL"], False, "employee", False),
    "hr_partner": (["hr"], "confidential", ["ALL"], True, "employee", False),
    "data_engineer": (["sales", "finance", "hr"], "internal", ["ALL"], False, "employee", True),
    "employee_viewer": ([], "public", ["ALL"], False, "employee", False),
}

ROW_REGIONS = ["US", "EU"]  # finite set of region values present in data


def ref(t, i):
    return {"__entity": {"type": t, "id": i}}


def build(catalog=CATALOG, extra_tables=None):
    ents = []
    dbs = sorted({t.split(".")[0] for t in catalog} | {t.split(".")[0] for t in (extra_tables or {})})
    for db in dbs:
        ents.append({"uid": {"type": "Database", "id": db}, "attrs": {"domain": ref("Domain", db)}, "parents": []})
    tables = dict(catalog)
    tables.update(extra_tables or {})
    for t, (cls, cols, pii, rowcol) in tables.items():
        db = t.split(".")[0]
        attrs = {"database": ref("Database", db)}
        if cls is not None:
            attrs["classification"] = RANK[cls]
        if rowcol:
            attrs["row_region_column"] = rowcol
        ents.append({"uid": {"type": "Table", "id": t}, "attrs": attrs, "parents": [{"type": "Database", "id": db}]})
        for c in cols:
            ents.append({"uid": {"type": "Column", "id": f"{t}.{c}"},
                         "attrs": {"table": ref("Table", t), "pii": c in pii},
                         "parents": [{"type": "Table", "id": t}]})
        if rowcol:
            for r in ROW_REGIONS:
                ents.append({"uid": {"type": "Row", "id": f"{t}#{r}"},
                             "attrs": {"table": ref("Table", t), "region": ref("Region", r)},
                             "parents": [{"type": "Table", "id": t}]})
    for role, (doms, clr, regs, pii, emp, cw) in PRINCIPALS.items():
        ents.append({"uid": {"type": "User", "id": role}, "attrs": {
            "role": role,
            "domains": [ref("Domain", d) for d in doms],
            "clearance": RANK[clr],
            "regions": [ref("Region", r) for r in regs],
            "pii_access": pii,
            "employment": ref("Employment", emp),
            "can_write": cw,
        }, "parents": []})
    ents.append({"uid": {"type": "Gateway", "id": "crm"}, "attrs": {}, "parents": []})
    return ents


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "policy" / "entities.json"
    out.write_text(json.dumps(build(), indent=1) + "\n")
    print(f"wrote {out}")

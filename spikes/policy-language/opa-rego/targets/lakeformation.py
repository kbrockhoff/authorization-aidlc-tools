"""Prototype: Rego partial-evaluation residuals -> Lake Formation plan JSON.

* LF-Tag expression grants: partially evaluate `data.authz.data_plane.allow`
  per (principal, action) with `input.resource` unknown. Each residual query
  is a conjunction over resource attributes = one LF-Tag expression (AND across
  keys, OR within a key). P6 (deny) arrives already folded in as narrowing
  (`not classification = "confidential"`), which is what LF needs (no deny).
* Data cells filters: the compile API's SQL target on `row_ok` (input.row
  unknown) gives the row filter; `columns` gives the column list.
* Soundness (I6): an LF semantics simulator computes effective access under
  the plan and compares it with OPA, exhaustively over the catalog
  (principals x tables x columns x row-region values).
Writes out/lakeformation-plan.json and out/lakeformation-i6.json.
"""
from __future__ import annotations

import json
import re
import sys
from itertools import product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import spike  # noqa: E402

TAG_DOMAINS = {"domain": ["sales", "finance", "hr"], "classification": ["public", "internal", "confidential"],
               "pii": ["false", "true"], "kind": ["table", "column"]}
LF_PERMS = {"read": ["SELECT"], "describe": ["DESCRIBE"], "write": ["INSERT", "DELETE"]}
ACCOUNT = "111122223333"


def lit(expr) -> tuple[str, set] | None:
    """One residual expression -> (resource key, allowed values) or None."""
    t = expr["terms"]
    if not isinstance(t, list):
        return None
    op = ".".join(str(x["value"]) for x in t[0]["value"])
    args = t[1:]
    refs = [a for a in args if a["type"] == "ref"]
    consts = [a for a in args if a["type"] != "ref"]
    if len(refs) != 1 or len(consts) != 1:
        return None
    path = [x["value"] for x in refs[0]["value"]]
    if path[:2] != ["input", "resource"] or len(path) != 3 or path[2] not in TAG_DOMAINS:
        return None
    key, c = path[2], consts[0]
    if op in ("eq", "equal"):
        vals = {str(c["value"]).lower()}
    elif op == "internal.member_2" and c["type"] in ("array", "set"):
        vals = {str(x["value"]).lower() for x in c["value"]}
    else:
        return None
    if expr.get("negated"):
        vals = set(TAG_DOMAINS[key]) - vals
    return key, vals


def residual_to_expressions(queries) -> tuple[list[dict], list[str]]:
    exprs, untranslatable = [], []
    for q in queries:
        cons = {k: set(v) for k, v in TAG_DOMAINS.items()}
        ok = True
        for e in q:
            r = lit(e)
            if r is None:
                untranslatable.append(json.dumps(e["terms"])[:200])
                ok = False
                continue
            cons[r[0]] &= r[1]
        if ok and all(cons.values()):  # drop contradictory queries
            exprs.append(cons)
    return exprs, untranslatable


def simplify(exprs: list[dict]) -> list[dict]:
    """Merge conjunctions that differ in exactly one key (union its values)
    and drop conjunctions subsumed by another. Preserves the DNF's meaning."""
    exprs = [{k: set(v) for k, v in e.items()} for e in exprs]
    changed = True
    while changed:
        changed = False
        for i in range(len(exprs)):
            for j in range(i + 1, len(exprs)):
                a, b = exprs[i], exprs[j]
                diff = [k for k in a if a[k] != b[k]]
                if len(diff) <= 1:
                    if diff:
                        a[diff[0]] = a[diff[0]] | b[diff[0]]
                    del exprs[j]
                    changed = True
                    break
            if changed:
                break
    return [e for i, e in enumerate(exprs)
            if not any(j != i and all(e[k] <= o[k] for k in e) and e != o for j, o in enumerate(exprs))]


def lf_expression(cons: dict, extra: dict | None = None) -> list[dict]:
    out = []
    for k, vals in {**cons, **(extra or {})}.items():
        if k == "kind" or set(vals) == set(TAG_DOMAINS.get(k, [])):
            continue
        out.append({"TagKey": k, "TagValues": sorted(vals)})
    return sorted(out, key=lambda x: x["TagKey"])


def trace(principal: dict, action: str, cons: dict) -> list[str]:
    """Heuristic source-rule attribution from the residual's shape. Precise
    traceability would need one partial evaluation per permit clause."""
    rules = []
    if action == "write":
        rules.append("P5")
    else:
        if cons["classification"] - {"public"}:
            rules.append("P1")
        if "public" in cons["classification"]:
            rules.append("P2" if cons["domain"] == set(TAG_DOMAINS["domain"]) else "P1/P2")
    if principal.get("employment") != "employee" and "confidential" not in cons["classification"]:
        rules.append("P6 (narrowing)")
    if cons["pii"] == {"false"}:
        rules.append("P3")
    return rules


def build_plan(opa: spike.Opa) -> dict:
    cat = spike.CATALOG
    tables = cat["catalog"]["tables"]
    plan = {
        "format": "authz-spike/lakeformation-plan/v0",
        "assumptions": [
            "LF grants combine as a union; there is no deny",
            "LF-Tag inheritance: database -> table -> column; a column assignment of the same key overrides the inherited value",
            "A tag-expression SELECT grant on TABLE resources grants exactly the columns whose effective tags match",
            "A data cells filter grant gives the filter's columns on rows matching its row filter",
            "IAMAllowedPrincipals is revoked on every database/table in scope and default create permissions are empty",
            "No IAM principal has s3:GetObject on registered locations (all access goes through LF)",
            "Principals are IAM roles named after scenario roles; role attributes are the catalog snapshot",
        ],
        "lf_tags": [{"TagKey": k, "TagValues": v} for k, v in TAG_DOMAINS.items() if k != "kind"]
        + [{"TagKey": "row_scope", "TagValues": ["all_rows", "regional"]}],
        "tag_assignments": [], "grants": [], "data_cells_filters": [], "iam": [], "untranslatable": [],
        "account_settings": {"CreateDatabaseDefaultPermissions": [], "CreateTableDefaultPermissions": [],
                             "revoke_IAMAllowedPrincipals_on": sorted({t["database"] for t in tables.values()})},
    }
    for db in sorted({t["database"] for t in tables.values()}):
        dom = next(t["domain"] for t in tables.values() if t["database"] == db)
        plan["tag_assignments"].append({"Resource": {"Database": {"Name": db}}, "LFTags": [{"TagKey": "domain", "TagValues": [dom]}], "source": "catalog"})
    for tn, t in tables.items():
        db, name = tn.split(".", 1)
        tags = [{"TagKey": "pii", "TagValues": ["false"]},
                {"TagKey": "row_scope", "TagValues": ["regional" if t.get("row_region_column") else "all_rows"]}]
        if "classification" in t:
            tags.insert(0, {"TagKey": "classification", "TagValues": [t["classification"]]})
        else:
            plan["untranslatable"].append({"what": f"table {tn}", "why": "no classification: cannot assign LF-Tag (untagged resource, hole class 8a.5)"})
        plan["tag_assignments"].append({"Resource": {"Table": {"DatabaseName": db, "Name": name}}, "LFTags": tags, "source": "catalog"})
        for c in t["columns"]:
            if c.get("pii"):
                plan["tag_assignments"].append({"Resource": {"TableWithColumns": {"DatabaseName": db, "Name": name, "ColumnNames": [c["name"]]}},
                                                "LFTags": [{"TagKey": "pii", "TagValues": ["true"]}], "source": "catalog"})
    for pname, p in cat["principals"].items():
        arn = f"arn:aws:iam::{ACCOUNT}:role/{pname}"
        regional = "ALL" not in p["regions"]
        for action, perms in LF_PERMS.items():
            res = opa._post(f"/v1/compile", {"query": "data.authz.data_plane.allow == true",
                                              "input": {"principal": p, "action": action}, "unknowns": ["input.resource"]})
            queries = res.get("result", {}).get("queries", [])
            exprs, bad = residual_to_expressions(queries)
            level = "column" if action == "read" else "table"
            exprs = simplify([e for e in exprs if level in e["kind"]])
            for b in bad:
                plan["untranslatable"].append({"principal": pname, "action": action, "literal": b})
            seen = set()
            for cons in exprs:
                extra = {"row_scope": {"all_rows"}} if (regional and action == "read") else None
                e = lf_expression(cons, extra)
                key = json.dumps(e)
                if key in seen:
                    continue
                seen.add(key)
                plan["grants"].append({"Principal": {"DataLakePrincipalIdentifier": arn},
                                       "Resource": {"LFTagPolicy": {"ResourceType": "TABLE", "Expression": e}},
                                       "Permissions": perms, "PermissionsWithGrantOption": [],
                                       "source": {"rules": trace(p, action, cons), "residual": {k: sorted(v) for k, v in cons.items()}}})
        # P4: data cells filters for regional principals on regional tables
        for tn, t in tables.items():
            if not (regional and t.get("row_region_column")):
                continue
            inp = {"principal": p, "action": "read", "resource": t}
            r = opa.data("authz/data_plane", inp)
            if not r.get("allow"):
                continue
            sql = opa.sql_filter("authz/data_plane/row_ok", inp, ["input.row"])["result"]["query"]
            expr = spike.normalize_sql(sql)
            db, name = tn.split(".", 1)
            fname = f"{pname}__{name}"
            plan["data_cells_filters"].append({"TableCatalogId": ACCOUNT, "DatabaseName": db, "TableName": name, "Name": fname,
                                               "RowFilter": {"FilterExpression": expr} if expr else {"AllRowsWildcard": {}},
                                               "ColumnNames": sorted(r.get("columns", [])),
                                               "source": {"rules": ["P1", "P3", "P4"], "opa_sql": sql}})
            plan["grants"].append({"Principal": {"DataLakePrincipalIdentifier": arn},
                                   "Resource": {"DataCellsFilter": {"TableCatalogId": ACCOUNT, "DatabaseName": db, "TableName": name, "Name": fname}},
                                   "Permissions": ["SELECT"], "PermissionsWithGrantOption": [], "source": {"rules": ["P4"]}})
        # P7: no admin rights. IAM is scoped so it cannot bypass LF.
        plan["iam"].append({"Role": pname, "Allow": ["lakeformation:GetDataAccess", "glue:GetDatabase*", "glue:GetTable*", "glue:GetPartition*"],
                            "ExplicitDeny": ["s3:GetObject on registered locations", "lakeformation:Grant*", "lakeformation:Revoke*",
                                             "lakeformation:*LFTag*", "glue:Update*", "glue:Delete*"],
                            "source": {"rules": ["P7", "G4: no LF bypass"]}})
    return plan


# ------------------------------------------------------------------ simulator
def eff_tags(plan, db, table, col):
    tags = {}
    for a in plan["tag_assignments"]:
        r = a["Resource"]
        if "Database" in r and r["Database"]["Name"] == db:
            lvl = 0
        elif "Table" in r and (r["Table"]["DatabaseName"], r["Table"]["Name"]) == (db, table):
            lvl = 1
        elif "TableWithColumns" in r and (r["TableWithColumns"]["DatabaseName"], r["TableWithColumns"]["Name"]) == (db, table) \
                and col in r["TableWithColumns"]["ColumnNames"]:
            lvl = 2
        else:
            continue
        for t in a["LFTags"]:
            if t["TagKey"] not in tags or tags[t["TagKey"]][0] <= lvl:
                tags[t["TagKey"]] = (lvl, set(t["TagValues"]))
    return {k: v for k, (_, v) in tags.items()}


def expr_matches(expr, tags):
    return all(k["TagKey"] in tags and tags[k["TagKey"]] & set(k["TagValues"]) for k in expr)


def row_pred(expr: str | None, region: str) -> bool:
    if not expr:
        return True
    if expr.strip() == "0 = 1":
        return False
    m = re.fullmatch(r"(\w+) IN \((.*)\)", expr.strip())
    if not m:
        raise ValueError(f"simulator cannot evaluate {expr!r}")
    return region in [v.strip().strip("'") for v in m.group(2).split(",")]


def lf_can(plan, arn, perm, db, table, col=None, region=None, y=None) -> bool:
    y = y or {}
    if db in y.get("iam_allowed_principals_all", []):
        return True  # Y1: IAM-only access mode on the database
    if (arn, db) in y.get("s3_direct", []) and perm == "SELECT":
        return True  # Y2: S3 read bypasses LF entirely
    for g in plan["grants"]:
        if g["Principal"]["DataLakePrincipalIdentifier"] != arn or perm not in g["Permissions"]:
            continue
        r = g["Resource"]
        if "LFTagPolicy" in r:
            cols = [col] if col else [None]
            if expr_matches(r["LFTagPolicy"]["Expression"], eff_tags(plan, db, table, cols[0])):
                return True
        elif "DataCellsFilter" in r and col is not None:
            f = next(f for f in plan["data_cells_filters"] if f["Name"] == r["DataCellsFilter"]["Name"])
            if (f["DatabaseName"], f["TableName"]) == (db, table) and col in f["ColumnNames"] \
                    and row_pred(f["RowFilter"].get("FilterExpression"), region):
                return True
    return False


def soundness(plan, opa, y=None) -> dict:
    cat = spike.CATALOG
    unsound, incomplete, checked = [], [], 0
    for (pname, p), (tn, t) in product(cat["principals"].items(), cat["catalog"]["tables"].items()):
        arn = f"arn:aws:iam::{ACCOUNT}:role/{pname}"
        db, name = tn.split(".", 1)
        tbl = opa.data("authz/data_plane", {"principal": p, "action": "read", "resource": t})
        for c, region in product(t["columns"], ["US", "EU", "APAC"]):
            row = {"region": region}
            src = bool(tbl.get("allow")) and c["name"] in tbl.get("columns", []) and \
                bool(opa.data("authz/data_plane/row_ok", {"principal": p, "resource": t, "row": row}))
            lf = lf_can(plan, arn, "SELECT", db, name, c["name"], region, y)
            checked += 1
            req = {"principal": pname, "perm": "SELECT", "table": tn, "column": c["name"], "row.region": region}
            if lf and not src:
                unsound.append(req)
            if src and not lf:
                incomplete.append(req)
        if unsound:  # surface PII leaks first in the examples
            unsound.sort(key=lambda r: not any(c.get("pii") and c["name"] == r.get("column") for c in t["columns"]))
        for action, perms in (("describe", ["DESCRIBE"]), ("write", ["INSERT", "DELETE"])):
            src = bool(opa.data("authz/data_plane", {"principal": p, "action": action, "resource": t}).get("allow"))
            for perm in perms:
                lf = lf_can(plan, arn, perm, db, name, None, None, y)
                checked += 1
                req = {"principal": pname, "perm": perm, "table": tn}
                if lf and not src:
                    unsound.append(req)
                if src and not lf:
                    incomplete.append(req)
    return {"checked_requests": checked, "assurance": "exhaustive (catalog snapshot x region values {US, EU, APAC})",
            "sound": not unsound, "unsound_examples": unsound[:5], "unsound_count": len(unsound),
            "complete": not incomplete, "incomplete_examples": incomplete[:5], "incomplete_count": len(incomplete)}


def main() -> int:
    with spike.opa_server() as opa:
        plan = build_plan(opa)
        res = {"reference": soundness(plan, opa),
               "Y1 IAMAllowedPrincipals ALL on sales": soundness(plan, opa, {"iam_allowed_principals_all": ["sales"]}),
               "Y2 data_engineer s3:GetObject on hr/": soundness(plan, opa, {"s3_direct": [(f"arn:aws:iam::{ACCOUNT}:role/data_engineer", "hr")]})}
    spike.OUT.mkdir(exist_ok=True)
    (spike.OUT / "lakeformation-plan.json").write_text(json.dumps(plan, indent=1))
    (spike.OUT / "lakeformation-i6.json").write_text(json.dumps(res, indent=1))
    print(f"grants={len(plan['grants'])} filters={len(plan['data_cells_filters'])} untranslatable={len(plan['untranslatable'])}")
    for k, v in res.items():
        print(f"{k}: sound={v['sound']} ({v['unsound_count']}) complete={v['complete']} ({v['incomplete_count']}) "
              f"checked={v['checked_requests']} ex={v['unsound_examples'][:1] or v['incomplete_examples'][:1]}")
    return 0 if res["reference"]["sound"] else 1


if __name__ == "__main__":
    sys.exit(main())

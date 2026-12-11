"""Prototype: Cerbos policy -> AWS Lake Formation plan JSON, plus an
exhaustive I6 (translation soundness/completeness) check.

Translation strategy (per IAM role = scenario principal, attributes static):
  * LF-Tags: domain (db), classification (table), pii (table default false,
    column override true), row_filtered (table).
  * SELECT / DESCRIBE / INSERT+DELETE: finite-domain expansion. The tag value
    space is small (3x3x2x2), so every tag combination is decided by the PDP
    (CheckResources) and the allowed set is compressed into LF-Tag
    expression grants (AND across keys, OR within a key).
    The PlanResources residual for `table` still contains the rank map index,
    so it is NOT translated directly (see findings).
  * Rows (P4): PlanResources on kind `row` with region unknown -> SQL
    -> data cells filter on each row-filtered catalog table. Tag grants for
    such principals carry row_filtered=false so the unfiltered grant cannot
    union-widen the filter.
  * Deny (P6) has no LF counterpart: it is realised by NARROWING (the
    contractor's allowed classification set simply lacks `confidential`).
  * Admin actions (P7): never granted; enforced by absence + drift check.

LF semantics model used by the I6 check (trust base, ASM-LF-*):
  1 grants combine as a union; no deny
  2 a column inherits table/db tags; a column-level tag overrides the same key
  3 tag expression matches iff for every key in it the resource's value is in
    the listed values
  4 a data cells filter grant gives the listed columns of rows satisfying the
    SQL row filter of that one table
  5 IAMAllowedPrincipals / S3 data access, when present, bypass all of the above
"""
import itertools
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SPIKE = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SPIKE, "scripts"))
from scenario_model import CATALOG, PRINCIPALS, column_res, principal, row_res, table_res  # noqa: E402
from pdp import PDP  # noqa: E402
from rowfilter import Untranslatable, plan_to_filter  # noqa: E402

DOMAINS = ["sales", "finance", "hr"]
CLS = ["public", "internal", "confidential"]
DATA_PRINCIPALS = [r for r in PRINCIPALS if r != "policy_deployer"]
ROLE_ARN = "arn:aws:iam::111122223333:role/{}"
REGIONS = ["US", "EU", "APAC"]  # APAC: a value no principal names


def allowed(pdp, p, kind, attr, action):
    return pdp.check(p, {"kind": kind, "id": "probe", "attr": attr}, [action])[0][action] == "EFFECT_ALLOW"


def compress(points, keys):
    """points: set of tuples over keys. Return list of {key: [values]} boxes
    whose union equals the set (greedy: group by all-but-first key)."""
    boxes = []
    rest = {}
    for pt in sorted(points):
        rest.setdefault(pt[1:], set()).add(pt[0])
    grouped = {}
    for tail, firsts in rest.items():
        grouped.setdefault(frozenset(firsts), []).append(tail)
    for firsts, tails in grouped.items():
        # merge tails on the second key when the remaining keys agree
        sub = {}
        for t in tails:
            sub.setdefault(t[1:], set()).add(t[0])
        for tail2, seconds in sub.items():
            box = {keys[0]: sorted(firsts), keys[1]: sorted(seconds)}
            for k, v in zip(keys[2:], tail2):
                box[k] = [v]
            boxes.append(box)
    return boxes


def translate(pdp):
    plan = {"lf_tags": {"domain": DOMAINS, "classification": CLS, "pii": ["false", "true"], "row_filtered": ["false", "true"]},
            "tag_assignments": [], "grants": [], "data_cells_filters": [], "untranslatable": [], "traceability": {},
            "settings": {"iam_allowed_principals": [], "s3_direct_access": []}}
    for t, (d, c, cols, pii, rrc) in CATALOG.items():
        db = t.split(".")[0]
        plan["tag_assignments"].append({"resource": {"Database": db}, "tags": {"domain": d}})
        plan["tag_assignments"].append({"resource": {"Table": t}, "tags": {"classification": c, "pii": "false", "row_filtered": str(rrc is not None).lower()}})
        for col in pii:
            plan["tag_assignments"].append({"resource": {"TableWithColumns": t, "Column": col}, "tags": {"pii": "true"}})
    gid = 0
    for role in DATA_PRINCIPALS:
        p = principal(role)
        arn = ROLE_ARN.format(role)
        restricted_rows = "ALL" not in p["attr"]["regions"]
        # SELECT: (domain, classification, pii) where table read & column read
        sel = set()
        for d, c, pii in itertools.product(DOMAINS, CLS, [False, True]):
            if allowed(pdp, p, "table", {"domain": d, "classification": c, "row_filtered": False}, "read") and \
               allowed(pdp, p, "column", {"domain": d, "classification": c, "pii": pii}, "read"):
                sel.add((d, c, str(pii).lower()))
        for box in compress(sel, ["domain", "classification", "pii"]):
            if restricted_rows:
                box["row_filtered"] = ["false"]
            gid += 1
            plan["grants"].append({"id": f"G{gid}", "Principal": arn, "Resource": {"LFTagPolicy": {"ResourceType": "TABLE", "Expression": box}},
                                   "Permissions": ["SELECT"], "source_rules": ["P1_domain_read|P2_public_read", "P1_P3_domain_read_column|P2_P3_public_read_column", "P6_contractor_deny (narrowing)"]})
        # DESCRIBE
        desc = {(d, c) for d, c in itertools.product(DOMAINS, CLS)
                if allowed(pdp, p, "table", {"domain": d, "classification": c, "row_filtered": False}, "describe")}
        for box in compress(desc, ["domain", "classification"]):
            gid += 1
            plan["grants"].append({"id": f"G{gid}", "Principal": arn, "Resource": {"LFTagPolicy": {"ResourceType": "TABLE", "Expression": box}},
                                   "Permissions": ["DESCRIBE"], "source_rules": ["P1_domain_read", "P2_public_read", "P6_contractor_deny (narrowing)"]})
        # write -> INSERT, DELETE
        wr = {(d, c) for d, c in itertools.product(DOMAINS, CLS)
              if allowed(pdp, p, "table", {"domain": d, "classification": c, "row_filtered": False}, "write")}
        for box in compress(wr, ["domain", "classification"]):
            gid += 1
            plan["grants"].append({"id": f"G{gid}", "Principal": arn, "Resource": {"LFTagPolicy": {"ResourceType": "TABLE", "Expression": box}},
                                   "Permissions": ["INSERT", "DELETE"], "source_rules": ["P5_write", "P6_contractor_deny (narrowing)"]})
        # admin: P7 -> nothing; assert PDP agrees on whole tag space
        for a in ("alter", "drop", "manage_tags", "grant"):
            assert not any(allowed(pdp, p, "table", {"domain": d, "classification": c, "row_filtered": False}, a)
                           for d, c in itertools.product(DOMAINS, CLS))
        # rows: data cells filters on row-filtered catalog tables
        if restricted_rows:
            for t, (d, c, cols, pii, rrc) in CATALOG.items():
                if not rrc or not allowed(pdp, p, "table", table_res(t)["attr"], "read"):
                    continue
                rplan = pdp.plan(p, "row", row_res(t)["attr"], "read")
                try:
                    kind, sql = plan_to_filter(rplan)
                except Untranslatable as e:
                    plan["untranslatable"].append({"rule": "P4", "principal": role, "table": t, "reason": str(e)})
                    continue
                if kind == "ALWAYS_DENIED":
                    continue
                readable = [col for col in cols if allowed(pdp, p, "column", column_res(t, col)["attr"], "read")]
                name = f"{role}__{t.replace('.', '_')}"
                f = {"Name": name, "TableName": t, "RowFilter": {"FilterExpression": sql} if sql else {"AllRowsWildcard": {}},
                     "ColumnNames": readable, "source_rules": ["P1_P4_domain_read_rows", "P3 (column list)"],
                     "plan_ast": rplan["filter"].get("condition")}
                plan["data_cells_filters"].append(f)
                gid += 1
                plan["grants"].append({"id": f"G{gid}", "Principal": arn, "Resource": {"DataCellsFilter": {"TableName": t, "Name": name}},
                                       "Permissions": ["SELECT"], "source_rules": ["P1_P4_domain_read_rows"]})
    plan["untranslatable"] += [
        {"rule": "P7_admin_deny", "kind": "deny", "how": "not translatable as a rule (LF has no deny); realised by never emitting ALTER/DROP/grantable/LF-Tag permissions. Verified by drift check against live grants, data lake admins and IAM lakeformation:* (outside this prototype)"},
        {"rule": "P6_contractor_deny", "kind": "deny", "how": "realised by narrowing: contractor grants omit classification=confidential. Exact only because principal attributes are static per IAM role"},
        {"rule": "P1_describe_column", "kind": "allow", "how": "LF has no column-level DESCRIBE; table DESCRIBE exposes all column names (incl. PII names). Equivalent here because column describe has no P3 condition"},
        {"rule": "P4 on tables added later", "kind": "coverage", "how": "data cells filters are per table; a new row_filtered=true table gets no filter until regenerated, and tag grants for restricted principals require row_filtered=false, so it fails closed"},
    ]
    return plan


# ------------------------------------------------------------ LF semantics
def lf_tags(plan, t, col=None):
    tags = {}
    for a in plan["tag_assignments"]:
        r = a["resource"]
        if r.get("Database") == t.split(".")[0] or r.get("Table") == t or (col and r.get("TableWithColumns") == t and r.get("Column") == col):
            tags.update(a["tags"])  # order: db, table, column -> column overrides (ASM-LF-2)
    return tags


def matches(expr, tags):
    return all(k in tags and tags[k] in v for k, v in expr.items())


def lf_select_cell(plan, arn, t, col, region):
    if arn in plan["settings"]["iam_allowed_principals"] or "*" in plan["settings"]["iam_allowed_principals"]:
        return True, "IAMAllowedPrincipals"
    for s3 in plan["settings"]["s3_direct_access"]:
        if s3["principal"] == arn and t.startswith(s3["prefix"]):
            return True, "S3 direct"
    for g in plan["grants"]:
        if g["Principal"] != arn or "SELECT" not in g["Permissions"]:
            continue
        res = g["Resource"]
        if "LFTagPolicy" in res and matches(res["LFTagPolicy"]["Expression"], lf_tags(plan, t, col)):
            return True, g["id"]
        if "DataCellsFilter" in res and res["DataCellsFilter"]["TableName"] == t:
            f = next(x for x in plan["data_cells_filters"] if x["Name"] == res["DataCellsFilter"]["Name"])
            if col in f["ColumnNames"]:
                rf = f["RowFilter"]
                if "AllRowsWildcard" in rf or eval_sql(rf["FilterExpression"], region):
                    return True, g["id"]
    return False, None


def eval_sql(sql, region):
    # tiny evaluator for the generated fragment: col IN (...) / col = '...'
    from rowfilter import canonical
    col, vals = canonical(sql)
    assert col == "region"
    return region in vals


def lf_table_perm(plan, arn, t, perm):
    for g in plan["grants"]:
        if g["Principal"] == arn and perm in g["Permissions"] and "LFTagPolicy" in g["Resource"] and \
           matches(g["Resource"]["LFTagPolicy"]["Expression"], lf_tags(plan, t)):
            return True, g["id"]
    return False, None


def check_i6(pdp, plan, catalog=CATALOG):
    """Exhaustive over roles x catalog tables x columns x regions x actions."""
    unsound, incomplete, n = [], [], 0
    for role in DATA_PRINCIPALS:
        p, arn = principal(role), ROLE_ARN.format(role)
        for t, (d, c, cols, pii, rrc) in catalog.items():
            tread = allowed(pdp, p, "table", table_res(t)["attr"], "read")
            for col in cols:
                cread = allowed(pdp, p, "column", column_res(t, col)["attr"], "read")
                for reg in (REGIONS if rrc else [None]):
                    src = tread and cread and (reg is None or allowed(pdp, p, "row", row_res(t, reg)["attr"], "read"))
                    lf, via = lf_select_cell(plan, arn, t, col, reg)
                    n += 1
                    cell = {"principal": role, "action": "read", "table": t, "column": col, "row_region": reg}
                    if lf and not src:
                        unsound.append({**cell, "granted_by": via})
                    if src and not lf:
                        incomplete.append(cell)
            for act, perm in (("describe", "DESCRIBE"), ("write", "INSERT"), ("write", "DELETE")):
                src = allowed(pdp, p, "table", table_res(t)["attr"], act)
                lf, via = lf_table_perm(plan, arn, t, perm)
                n += 1
                if lf and not src:
                    unsound.append({"principal": role, "action": act, "lf_permission": perm, "table": t, "granted_by": via})
                if src and not lf:
                    incomplete.append({"principal": role, "action": act, "table": t})
    return {"assurance": "exhaustive (finite catalog snapshot x 7 roles x regions {US,EU,APAC})", "checked": n,
            "sound": not unsound, "unsound_counterexamples": unsound[:5], "unsound_count": len(unsound),
            "complete": not incomplete, "completeness_gaps": incomplete[:5], "gap_count": len(incomplete)}


def main():
    out = {}
    with PDP() as pdp:
        plan = translate(pdp)
        out["i6"] = check_i6(pdp, plan)
        # Y1: IAMAllowedPrincipals left on database sales  (ASM-LF-5)
        y1 = json.loads(json.dumps(plan))
        y1["settings"]["iam_allowed_principals"] = ["*"]
        out["Y1_IAMAllowedPrincipals"] = check_i6(pdp, y1)
        # Y2: data_engineer has s3:GetObject on hr/ prefix
        y2 = json.loads(json.dumps(plan))
        y2["settings"]["s3_direct_access"] = [{"principal": ROLE_ARN.format("data_engineer"), "prefix": "hr."}]
        out["Y2_S3_bypass"] = check_i6(pdp, y2)
        # X5: untagged table appears in the catalog
        cat = dict(CATALOG)
        cat["hr.compensation_bands"] = ("hr", None, ["grade", "salary_min", "salary_max"], [], None)
        untagged = [t for t in cat if not any(a["resource"].get("Table") == t for a in plan["tag_assignments"])]
        out["X5_coverage"] = {"untagged_tables": untagged,
                              "reachable_via_generated_grants": False,
                              "note": "an LF-Tag expression grant never matches a table without the classification tag; "
                                      "under target defaults it is reachable only through IAMAllowedPrincipals (Y1) or "
                                      "named-resource/database-wide grants made outside the plan"}
    os.makedirs(os.path.join(SPIKE, "out"), exist_ok=True)
    with open(os.path.join(HERE, "lakeformation_plan.json"), "w") as f:
        json.dump(plan, f, indent=1)
    with open(os.path.join(SPIKE, "out", "lakeformation_i6.json"), "w") as f:
        json.dump(out, f, indent=1)
    print(f"grants={len(plan['grants'])} filters={len(plan['data_cells_filters'])}")
    for k, v in out.items():
        if "sound" in v:
            print(k, {x: v[x] for x in ("checked", "sound", "unsound_count", "complete", "gap_count")},
                  (v["unsound_counterexamples"][:1] or ""))
        else:
            print(k, v["untagged_tables"])


if __name__ == "__main__":
    main()

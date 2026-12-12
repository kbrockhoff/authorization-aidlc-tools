"""Lake Formation plan prototype + I6 soundness/completeness check.

Translation strategy ("semantic compilation over tag combinations"):
  * The data-plane policy only reads resource attributes that become LF-Tags
    (domain, classRank -> classification, pii) plus rowRegion (-> data cells filter).
    This is checked structurally first; any other resource attribute => untranslatable.
  * Because LF has no deny, we never translate rules one by one. Instead, for each
    principal (role snapshot) and each tag combination, we ask the policy model
    (Z3 encoder of the XACML, which agrees with AuthzForce) for the EFFECTIVE decision,
    so P3/P4/P6/P7 denies are already applied ("deny -> narrowing").
  * Permitted combinations are grouped into exact LF tag expressions
    (AND across keys, OR within a key); grouping only merges identical sets, so
    the union of expressions equals the permitted set exactly.
  * Tables with a row filter column get LF-Tag row_scope=region; for principals whose
    row probes are not all permitted, tag grants are restricted to row_scope=none and
    named data cells filters (columns + row expression) are emitted instead.

I6 check: an LF semantics model (union of grants; column tags inherit from table and
database; data cells filters restrict columns+rows) is evaluated over every
role x table x column x action x region-probe and compared with the source policy:
plan ⊆ source (soundness) and source ⊆ plan (completeness). Assurance: exhaustive
over the finite catalog/role snapshot. Optional --inject Y1|Y2 adds target-side
defects to show the check detects them.
"""
import argparse
import itertools
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SPIKE = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SPIKE, "scripts"))
sys.path.insert(0, os.path.join(SPIKE, "smt"))
import scenario as S  # noqa: E402
import xacml_smt as X  # noqa: E402

TAG_ATTRS = {"domain", "classRank", "pii", "rowRegion", "resourceType", "resourceId"}
ACTION_MAP = {"read": ["SELECT"], "describe": ["DESCRIBE"], "write": ["INSERT", "DELETE"],
              "alter": ["ALTER"], "drop": ["DROP"], "manage_tags": ["ASSOCIATE (LF-Tag)"], "grant": ["GRANT_OPTION"]}
DOMAINS = ["sales", "finance", "hr"]
CLASSES = ["public", "internal", "confidential"]


class Model:
    def __init__(self, policy_dir):
        self.enc = X.Encoder(policy_dir)
        self.cache = {}

    def permit(self, attrs):
        key = json.dumps(attrs, sort_keys=True)
        if key not in self.cache:
            self.cache[key] = X.concrete_decision(self.enc, attrs) == "Permit"
        return self.cache[key]


def structural_check(policy_dir):
    """Which data-plane rules read resource attributes that have no LF realization?"""
    enc = X.Encoder(policy_dir)
    untrans = []
    for pid, root in enc.elems.items():
        for rule in root.iter(X.NS + "Rule"):
            used = {S.BY_KEY.get((d.get("Category"), d.get("AttributeId")), d.get("AttributeId"))
                    for d in rule.iter(X.NS + "AttributeDesignator") if d.get("Category") == S.RES}
            extra = used - TAG_ATTRS
            rid = rule.get("RuleId").rsplit("/", 1)[-1]
            if "toolName" in used or "destructiveHint" in used or pid.endswith("agent-plane"):
                untrans.append({"rule": rid, "reason": "agent-plane rule (tool resource); enforced by AgentCore/Google targets, not Lake Formation"})
            elif extra:
                untrans.append({"rule": rid, "reason": f"reads resource attributes with no LF-Tag: {sorted(extra)}"})
    return untrans


def group_expressions(combos):
    """combos: set of dicts (key->value). Return list of {key: [values]} whose product-union == combos."""
    keys = sorted({k for c in combos for k in c})
    exprs = [{k: frozenset([c[k]]) for k in keys} for c in combos]
    changed = True
    while changed:
        changed = False
        for k in keys:
            groups = {}
            for e in exprs:
                sig = tuple((kk, e[kk]) for kk in keys if kk != k)
                groups.setdefault(sig, set()).update(e[k])
            new = [dict(list(sig) + [(k, frozenset(v))]) for sig, v in groups.items()]
            if len(new) < len(exprs):
                exprs, changed = new, True
    return [{k: sorted(v) for k, v in e.items()} for e in sorted(exprs, key=lambda e: json.dumps({k: sorted(v) for k, v in e.items()}, sort_keys=True))]


def translate(policy_dir):
    m = Model(policy_dir)
    plan = {"target": "aws-lakeformation", "source_policy": os.path.relpath(policy_dir, SPIKE),
            "lf_tags": {"domain": DOMAINS, "classification": CLASSES, "pii": ["true", "false"], "row_scope": ["none", "region"]},
            "tag_assignments": [], "grants": [], "data_cells_filters": [], "untranslatable": structural_check(policy_dir),
            "assumptions": [
                "LF grants combine as a union; no deny (narrowing only)",
                "Column LF-Tags inherit from table and database; a column-level assignment overrides the inherited value for that key",
                "A tag-expression grant applies to a column iff every key in the expression matches the column's effective tags",
                "Data cells filter: grantee sees only the listed columns and rows satisfying row_filter",
                "Principal attributes are compiled per IAM role (finite role snapshot); new attribute combinations need recompilation",
                "Each request evaluated per column / per row-region probe composes to cell-level access: cell readable iff column read Permit AND row read Permit",
            ]}
    for db in DOMAINS:
        plan["tag_assignments"].append({"resource": {"database": db}, "tags": {"domain": [db]}})
    for t, (dom, cls, cols, rowcol) in S.CATALOG.items():
        plan["tag_assignments"].append({"resource": {"table": t}, "tags": {"classification": [cls], "pii": ["false"], "row_scope": ["region" if rowcol else "none"]}})
        for c, pii in cols:
            if pii:
                plan["tag_assignments"].append({"resource": {"column": f"{t}.{c}"}, "tags": {"pii": ["true"]}})

    for role in S.ROLES:
        subj = S.subject_attrs(role)
        iam = f"arn:aws:iam::111122223333:role/{role}"
        row_ok = {}  # (dom, cls) -> list of permitted region probes
        for dom, cls in itertools.product(DOMAINS, CLASSES):
            base = {**subj, "actionId": ["read"], "resourceType": ["table"], "domain": [dom], "classRank": [S.RANK[cls]]}
            row_ok[(dom, cls)] = [r for r in S.REGION_PROBES if m.permit({**base, "rowRegion": [r]})]
        restricted = {k for k, v in row_ok.items() if len(v) < len(S.REGION_PROBES)}

        # SELECT at column granularity
        sel = []
        for dom, cls, pii in itertools.product(DOMAINS, CLASSES, [True, False]):
            if m.permit({**subj, "actionId": ["read"], "resourceType": ["column"], "domain": [dom], "classRank": [S.RANK[cls]], "pii": [pii]}):
                scopes = ["none"] if (dom, cls) in restricted else ["none", "region"]
                for sc in scopes:
                    sel.append({"domain": dom, "classification": cls, "pii": str(pii).lower(), "row_scope": sc})
        for e in group_expressions([dict(t) for t in {tuple(sorted(c.items())) for c in sel}]):
            plan["grants"].append({"principal": iam, "permissions": ["SELECT"], "grantable": False, "lf_tag_expression": e, "source": "effective(P1,P2,P3,P4,P6,P8)"})
        # DESCRIBE / INSERT,DELETE / admin at table granularity
        for act in ["describe", "write"] + S.ADMIN_ACTIONS:
            ok = []
            for dom, cls in itertools.product(DOMAINS, CLASSES):
                if m.permit({**subj, "actionId": [act], "resourceType": ["table"], "domain": [dom], "classRank": [S.RANK[cls]]}):
                    ok.append({"domain": dom, "classification": cls})
            for e in group_expressions([dict(t) for t in {tuple(sorted(c.items())) for c in ok}]):
                plan["grants"].append({"principal": iam, "permissions": ACTION_MAP[act], "grantable": False, "lf_tag_expression": e,
                                       "source": {"describe": "effective(P1,P2,P6,P8)", "write": "effective(P5,P6,P8)"}.get(act, "P7 (should be empty)")})
        # Data cells filters for row-restricted tables this role may read
        for t, (dom, cls, cols, rowcol) in S.CATALOG.items():
            if not rowcol or (dom, cls) not in restricted:
                continue
            if not m.permit({**subj, "actionId": ["read"], **S.table_attrs(t)}):
                continue
            ok_cols = [c for c, _p in cols if m.permit({**subj, "actionId": ["read"], **S.column_attrs(t, c)})]
            regions = row_ok[(dom, cls)]
            if not ok_cols or not regions:
                continue
            if "__OTHER__" in regions:
                plan["untranslatable"].append({"rule": "P4", "reason": f"{role} on {t}: permitted rows are 'all except some values' - not emitted (would need NOT IN)"})
                continue
            row_expr = f"{rowcol} IN (" + ", ".join(f"'{r}'" for r in regions) + ")"
            db, tbl = t.split(".")
            name = f"{role}__{tbl}"
            plan["data_cells_filters"].append({"name": name, "database": db, "table": tbl, "column_names": ok_cols, "row_filter": {"filter_expression": row_expr}})
            plan["grants"].append({"principal": iam, "permissions": ["SELECT"], "grantable": False,
                                   "data_cells_filter": {"database": db, "table": tbl, "name": name}, "source": "effective(P1,P3,P4,P6)"})
    plan["untranslatable"].append({"rule": "A0-A4", "reason": "agent-plane rules are not Lake Formation concerns (AgentCore/Google targets)"})
    return plan, m


# ------------------------------------------------------------------ LF semantics model + I6
def column_tags(plan, table, col):
    tags = {}
    db = table.split(".")[0]
    for a in plan["tag_assignments"]:
        r = a["resource"]
        if r.get("database") == db:
            tags.update(a["tags"])
    for a in plan["tag_assignments"]:
        if a["resource"].get("table") == table:
            tags.update(a["tags"])
    for a in plan["tag_assignments"]:
        if a["resource"].get("column") == f"{table}.{col}":
            tags.update(a["tags"])
    return tags


def expr_matches(expr, tags):
    return all(any(v in vals for v in tags.get(k, [])) for k, vals in expr.items())


def lf_effective(plan, principal, table, col, perm, region=None, extra=()):
    """Is `perm` effective for principal on (table, col[, row region]) under the plan? extra = injected bypass paths."""
    for x in extra:
        if x(principal, table, col, perm):
            return True
    iam = f"arn:aws:iam::111122223333:role/{principal}"
    tags = column_tags(plan, table, col) if col else {k: v for k, v in column_tags(plan, table, "__none__").items()}
    for g in plan["grants"]:
        if g["principal"] not in (iam, "IAM_ALLOWED_PRINCIPALS") or perm not in g["permissions"]:
            continue
        if "lf_tag_expression" in g:
            e = g["lf_tag_expression"]
            if col is None:
                e = {k: v for k, v in e.items() if k != "pii"}
            if expr_matches(e, tags):
                return True
        elif "data_cells_filter" in g:
            f = next(f for f in plan["data_cells_filters"] if f["name"] == g["data_cells_filter"]["name"])
            if f"{f['database']}.{f['table']}" != table:
                continue
            if col is not None and col not in f["column_names"]:
                continue
            if region is not None:
                allowed = [s.strip(" '") for s in f["row_filter"]["filter_expression"].split("IN (")[1].rstrip(")").split(",")]
                if region not in allowed:
                    continue
            return True
        elif "database" in g and table.startswith(g["database"] + "."):
            return True
    return False


def check_i6(plan, m, extra=(), principals=None):
    principals = principals or list(S.ROLES)
    unsound, incomplete, checked = [], [], 0
    for role in principals:
        subj = S.subject_attrs(role) if role in S.ROLES else {"role": [role]}
        for t, (dom, cls, cols, rowcol) in S.CATALOG.items():
            probes = S.REGION_PROBES if rowcol else [None]
            for c, _p in cols:
                for r in probes:
                    src = m.permit({**subj, "actionId": ["read"], **S.column_attrs(t, c)}) and \
                        (r is None or m.permit({**subj, "actionId": ["read"], **S.table_attrs(t), "rowRegion": [r]}))
                    tgt = lf_effective(plan, role, t, c, "SELECT", r, extra)
                    checked += 1
                    cell = {"principal": role, "action": "read", "resource": f"{t}.{c}", "row_region": r}
                    if tgt and not src:
                        unsound.append(cell)
                    if src and not tgt:
                        incomplete.append(cell)
            for act in ["describe", "write"] + S.ADMIN_ACTIONS:
                src = m.permit({**subj, "actionId": [act], **S.table_attrs(t)})
                tgt = any(lf_effective(plan, role, t, None, p, None, extra) for p in ACTION_MAP[act])
                checked += 1
                cell = {"principal": role, "action": act, "resource": t}
                if tgt and not src:
                    unsound.append(cell)
                if src and not tgt:
                    incomplete.append(cell)
    return {"cells_checked": checked, "sound": not unsound, "complete": not incomplete,
            "unsound_examples": unsound[:5], "unsound_count": len(unsound),
            "incomplete_examples": incomplete[:5], "incomplete_count": len(incomplete),
            "assurance": "exhaustive (finite snapshot: 7 roles x 6 tables x 27 columns x 7 actions x region probes US/EU/__OTHER__)"}


INJECT = {
    # Y1: IAMAllowedPrincipals keeps ALL on database sales (8a.1)
    "Y1": lambda plan: plan["grants"].append({"principal": "IAM_ALLOWED_PRINCIPALS", "permissions": ["ALL", "SELECT", "DESCRIBE", "INSERT", "DELETE", "ALTER", "DROP"], "database": "sales", "source": "INJECTED Y1"}),
}


def y2_bypass(principal, table, col, perm):
    # Y2: data_engineer IAM role has s3:GetObject on the lake prefix hr/ -> reads hr.* files directly
    return principal == "data_engineer" and table.startswith("hr.") and perm == "SELECT"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("policy_dir", nargs="?", default=os.path.join(SPIKE, "xacml"))
    ap.add_argument("--out", default=os.path.join(HERE, "out", "lakeformation"))
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    plan, m = translate(a.policy_dir)
    json.dump(plan, open(os.path.join(a.out, "plan.json"), "w"), indent=2)
    res = {"I6": check_i6(plan, m)}
    y1 = json.loads(json.dumps(plan)); INJECT["Y1"](y1)
    res["Y1_injected"] = check_i6(y1, m, principals=list(S.ROLES) + ["any_iam_principal_with_glue_s3"])
    res["Y2_injected"] = check_i6(plan, m, extra=[y2_bypass])
    json.dump(res, open(os.path.join(a.out, "i6.json"), "w"), indent=2)
    print("grants:", len(plan["grants"]), "data cells filters:", len(plan["data_cells_filters"]))
    for k, v in res.items():
        print(k, "sound:", v["sound"], "complete:", v["complete"], "cells:", v["cells_checked"],
              "unsound:", v["unsound_count"], v["unsound_examples"][:2], "incomplete:", v["incomplete_count"], v["incomplete_examples"][:2])


if __name__ == "__main__":
    main()

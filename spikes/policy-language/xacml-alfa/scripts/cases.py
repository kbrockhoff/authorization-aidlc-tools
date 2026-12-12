"""Turns expected-decisions.yaml into XACML sub-requests, evaluates them with
AuthzForce (and optionally the SMT model), and composes per-case results
(decision + readable columns + row filter).

Per-request approach for row/column security:
  * table decision  = request(principal, action, table)
  * columns         = { c | request(principal, read, column c) = Permit }
  * row filter      = { r in REGION_PROBES | request(principal, read, table, rowRegion=r) = Permit }
                      rendered as "region IN (...)"; null if every probe (incl. __OTHER__) is permitted.
"""
import os

import yaml

import scenario as S

SPIKE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.abspath(os.path.join(SPIKE, "..", "..", ".."))
EXPECTED = os.path.join(REPO, "spikes", "policy-language", "inputs", "expected-decisions.yaml")


def load_expected():
    with open(EXPECTED) as f:
        return yaml.safe_load(f)


def resource_attrs(res):
    if res in S.CATALOG:
        return res, None, S.table_attrs(res)
    table, col = res.rsplit(".", 1)
    return table, col, S.column_attrs(table, col)


def build_requests(exp):
    """Returns (requests: key -> attrs, plan: case id -> description of sub-request keys)."""
    reqs, plan = {}, {}
    for c in exp["data_plane"]:
        cid, role, act, res = c["id"], c["principal"], c["action"], c["resource"]
        table, col, rattrs = resource_attrs(res)
        base = {**S.subject_attrs(role), "actionId": [act]}
        reqs[(cid, "main")] = {**base, **rattrs}
        p = {"kind": "data", "main": (cid, "main"), "columns": [], "rows": []}
        if col is None and act == "read":
            for cname, _pii in S.CATALOG[table][2]:
                k = (cid, "col", cname)
                reqs[k] = {**base, **S.column_attrs(table, cname)}
                p["columns"].append((cname, k))
            rowcol = S.CATALOG[table][3]
            if rowcol:
                for r in S.REGION_PROBES:
                    k = (cid, "row", r)
                    reqs[k] = {**base, **rattrs, "rowRegion": [r]}
                    p["rows"].append((r, k))
                p["rowcol"] = rowcol
        plan[cid] = p
    for c in exp["agent_plane"]:
        cid = c["id"]
        a = {**S.subject_attrs(c["on_behalf_of"]), "agentId": [S.AGENT], "actionId": ["invoke"], **S.tool_attrs(c["tool"])}
        if "amount" in (c.get("input") or {}):
            a["amount"] = [c["input"]["amount"]]
        reqs[(cid, "main")] = a
        plan[cid] = {"kind": "agent", "main": (cid, "main")}
    return reqs, plan


def compose(plan, decisions):
    out = {}
    for cid, p in plan.items():
        d = decisions[p["main"]]
        r = {"decision": "allow" if d == "Permit" else "deny", "raw": d}
        if p["kind"] == "data" and d == "Permit" and p["columns"]:
            r["columns"] = [c for c, k in p["columns"] if decisions[k] == "Permit"]
            if p["rows"]:
                ok = [rg for rg, k in p["rows"] if decisions[k] == "Permit"]
                if len(ok) == len(p["rows"]):
                    r["row_filter"] = None
                elif not ok:
                    r["row_filter"] = "FALSE"
                else:
                    if "__OTHER__" in ok:
                        r["row_filter"] = "UNREPRESENTABLE(other regions permitted)"
                    else:
                        r["row_filter"] = f"{p['rowcol']} IN (" + ", ".join(f"'{x}'" for x in ok) + ")"
            else:
                r["row_filter"] = None
        out[cid] = r
    return out


def compare(exp, got):
    rows = []
    for c in exp["data_plane"] + exp["agent_plane"]:
        g = got[c["id"]]
        problems = []
        if g["decision"] != c["decision"]:
            problems.append(f"decision {g['decision']} != {c['decision']}")
        if c["decision"] == "allow" and "columns" in c:
            if g.get("columns") != c["columns"]:
                problems.append(f"columns {g.get('columns')} != {c['columns']}")
            if g.get("row_filter") != c.get("row_filter"):
                problems.append(f"row_filter {g.get('row_filter')!r} != {c.get('row_filter')!r}")
        rows.append({"id": c["id"], "expected": c["decision"], "got": g, "pass": not problems, "problems": problems})
    return rows

"""Invariants I1-I5 (spikes/policy-language/inputs/invariants.md) as Z3
queries over the Cerbos encoding. Each query asks for a violating request;
UNSAT = proved for all principals/resources/attribute values/roles allowed
by the JSON Schemas; SAT = refuted with a concrete counterexample, which is
then replayed against the real PDP to confirm it."""
import os
import sys
import time

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))
from cerbos_z3 import Model, describe_model  # noqa: E402

DATA_KINDS = ["table", "column", "row"]
ADMIN = ["alter", "drop", "manage_tags", "grant"]
# Tool -> dataset it reads (tool data-dependency manifest, ASM-TOOLDATA)
TOOL_DATA = {"crm.lookup_customer": ("table", {"domain": "sales", "classification": "confidential", "row_filtered": True})}
# Reviewed, non-destructive tools that may ever be allowed (I4 open set)
TOOL_ALLOWLIST = ["crm.lookup_customer", "crm.issue_refund"]


def S(x):
    return z3.StringVal(x)


DUMP = None  # list -> collect SMT-LIB2 of every query (audit proof artifacts)


def solve(model, req, goal, extra=(), timeout_ms=60000):
    s = z3.Solver()
    s.set("timeout", timeout_ms)
    s.add(*req.constraints(), *extra, goal)
    if DUMP is not None:
        DUMP.append(s.to_smt2())
    t0 = time.time()
    r = s.check()
    dt = round(time.time() - t0, 3)
    if r == z3.unsat:
        return {"status": "proved", "solver_s": dt}
    if r == z3.sat:
        prettify(s, req)
        s.check()
        return {"status": "refuted", "solver_s": dt, "counterexample": describe_model(s.model(), req)}
    return {"status": "unknown", "solver_s": dt, "reason": s.reason_unknown()}


def prettify(s, req):
    """Keep the counterexample SAT but steer free values to readable ones
    (one role, named ids, the scenario agent, a numeric amount)."""
    prefs = [req.P.id == S("cex_user"),
             z3.PbEq([(b, 1) for b in req.roles.values()], 1)]
    if req.kind == "mcp_tool":
        prefs += [req.R.id == S("crm.export_all_customers"), req.R.id == S("crm.new_tool")]
        for path, val in [(("agent",), "sales_assistant"), (("server",), "crm")]:
            if path in req.R.cache:
                prefs.append(req.R.attr(list(path)).v == S(val))
        if ("input", "amount") in req.R.cache:
            a = req.R.attr(["input", "amount"])
            prefs += [z3.And(a.present, a.tag == 0, a.num == 1000000), z3.And(a.present, a.tag == 0)]
    else:
        prefs.append(req.R.id == S("example"))
    for pr in prefs:
        s.push()
        s.add(pr)
        if s.check() == z3.sat:
            s.pop()
            s.add(pr)
        else:
            s.pop()


def merge(results):
    st = "proved"
    for r in results:
        if r["status"] == "refuted":
            return r
        if r["status"] == "unknown":
            st = "unknown"
    return {"status": st, "solver_s": round(sum(r["solver_s"] for r in results), 3), "subqueries": len(results)}


def i1(m):
    """PII: pii_access=false never reads a pii=true column (direct path)."""
    req = m.request("column", "1")
    allow = m.decide(req)
    return solve(m, req, allow, [req.action == S("read"),
                                 req.P.attr(["pii_access"]).v == False,  # noqa: E712
                                 req.R.attr(["pii"]).v == True])  # noqa: E712


def i2(m):
    """Contractor: no action on confidential data, direct or via an agent tool."""
    out = []
    for k in DATA_KINDS:
        req = m.request(k, "2" + k)
        out.append((k, solve(m, req, m.decide(req), [req.P.attr(["employment"]).v == S("contractor"),
                                                     req.R.attr(["classification"]).v == S("confidential")])))
    for tool, (_, attrs) in TOOL_DATA.items():
        if attrs["classification"] != "confidential":
            continue
        req = m.request("mcp_tool", "2t")
        out.append((tool, solve(m, req, m.decide(req), [req.P.attr(["employment"]).v == S("contractor"),
                                                        req.R.id == S(tool)])))
    for _, r in out:
        if r["status"] == "refuted":
            r = dict(r)
            return r
    return merge([r for _, r in out])


def i3(m):
    """Delegation ceiling: agent may invoke a data tool for u => u may read
    that dataset directly (same principal, all attribute values, all roles)."""
    res = []
    for tool, (kind, attrs) in TOOL_DATA.items():
        rt = m.request("mcp_tool", "3t")
        rd = m.request(kind, "3d", principal_entity=rt.P, role_vars=rt.roles,
                       fixed_r={"id": "sales.customers", "attr": attrs}, action="read")
        goal = z3.And(m.decide(rt), z3.Not(m.decide(rd)))
        res.append(solve(m, rt, goal, [rt.R.id == S(tool), rt.action == S("invoke")] + rd.constraints()))
    return merge(res) if all(r["status"] != "refuted" for r in res) else next(r for r in res if r["status"] == "refuted")


def i4(m):
    """No destructive tool for any user/input/tool id (a), and no allow for
    any tool id outside the reviewed allow-list, i.e. tools added later (b)."""
    req = m.request("mcp_tool", "4a")
    a = solve(m, req, m.decide(req), [req.R.attr(["annotations", "destructive_hint"]).v == True])  # noqa: E712
    if a["status"] == "refuted":
        a["subproperty"] = "I4a destructive_hint"
        return a
    req = m.request("mcp_tool", "4b")
    b = solve(m, req, m.decide(req), [z3.And([req.R.id != S(t) for t in TOOL_ALLOWLIST])])
    if b["status"] == "refuted":
        b["subproperty"] = "I4b open tool set"
        return b
    return merge([a, b])


def i5(m):
    """Administration closed: no admin action on any data or tool kind."""
    res = []
    for k in DATA_KINDS + ["mcp_tool"]:
        req = m.request(k, "5" + k)
        res.append(solve(m, req, m.decide(req), [z3.Or([req.action == S(a) for a in ADMIN])]))
    for r in res:
        if r["status"] == "refuted":
            return r
    return merge(res)


INVARIANTS = {"I1": i1, "I2": i2, "I3": i3, "I4": i4, "I5": i5}


SCHEMA_DIR = os.path.join(os.path.dirname(HERE), "policies", "_schemas")


def fill_required(attr, schema_file):
    """Attributes the policy never reads are unconstrained in the model; give
    them any schema-valid value so the PDP accepts the replayed request."""
    import json as _j
    with open(os.path.join(SCHEMA_DIR, schema_file)) as f:
        sch = _j.load(f)

    def dflt(s):
        if "enum" in s:
            return s["enum"][0]
        t = s.get("type")
        if t == "boolean":
            return False
        if t == "array":
            return [s["items"]["enum"][0]] if s.get("minItems") else []
        if t == "object":
            return {}
        return "x"
    for k in sch.get("required", []):
        attr.setdefault(k, dflt(sch["properties"][k]))
    return attr


def cex_to_request(cex):
    """Turn a model counterexample into a Cerbos CheckResources request."""
    roles = [r if r != "__other__" else "some_other_role" for r in cex["principal"]["roles"]]
    pid = cex["principal"]["id"] or "cex_user"
    res = cex["resource"]
    attr = dict(res["attr"])
    if res["kind"] == "mcp_tool":
        attr.setdefault("input", {})
        attr.setdefault("annotations", {"read_only_hint": False, "destructive_hint": False})
        attr["annotations"].setdefault("read_only_hint", False)
        attr["annotations"].setdefault("destructive_hint", False)
        attr.setdefault("server", "crm")
        attr.setdefault("agent", "sales_assistant")
    if res["kind"] in ("table", "column", "row"):
        fill_required(attr, res["kind"] + ".json")
    return ({"id": pid, "roles": roles, "attr": fill_required(dict(cex["principal"]["attr"]), "principal.json")},
            {"kind": res["kind"], "id": res["id"] or "x", "attr": attr}, cex["action"] or "read")


def replay(pdp, cex):
    p, r, a = cex_to_request(cex)
    eff, meta = pdp.check(p, r, [a])
    return {"request": {"principal": p, "resource": r, "action": a}, "pdp_effect": eff[a],
            "validation_errors": meta.get("validationErrors")}


def run_all(policy_dir, pdp=None):
    m = Model(policy_dir)
    out = {}
    for k, f in INVARIANTS.items():
        r = f(m)
        r["assurance"] = "proof" if r["status"] == "proved" else ("refuted" if r["status"] == "refuted" else "none")
        if r["status"] == "refuted" and pdp is not None:
            r["pdp_replay"] = replay(pdp, r["counterexample"])
        out[k] = r
    return out


if __name__ == "__main__":
    import json
    from pdp import PDP
    d = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(HERE), "policies")
    with PDP(policy_dir=os.path.abspath(d)) as pdp:
        res = run_all(d, pdp)
    print(json.dumps(res, indent=1, default=str))
    # exit nonzero unless every invariant I1-I5 is proved (refuted/unknown fail)
    sys.exit(0 if all(r["status"] == "proved" for r in res.values()) else 1)

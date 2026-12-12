"""Prove invariants I1-I5 (and I3 relational) over the XACML policy with Z3, plus
rule-level hygiene checks (dead rules, redundant rules via equivalence).

Each check asks Z3 for a request that VIOLATES the property.
  unsat   -> proved for all attribute values allowed by the model (assurance: proof)
  sat     -> refuted; the model is decoded into a concrete counterexample request
  unknown -> reported as failure (never a pass)

A second, "snapshot" query re-asks the same question with the subject restricted
to the 7 scenario roles and resources to the catalog, to get a counterexample
in scenario vocabulary (still a solver query, over the finite snapshot).

usage: invariants.py [policy_dir] [--json out.json]
"""
import argparse
import json
import os
import sys
import time

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import xacml_smt as X  # noqa: E402
from xacml_smt import Env  # noqa: E402

S = X.S
ROOT = X.ROOT
TIMEOUT_MS = 30000


# ------------------------------------------------------------------ helpers
def has(env, name, value):
    b = env.by_name(name)
    _c, _i, dt, multi = S.ATTRS[name]
    v = X.lit(dt, str(value).lower() if dt == S.BOOL else str(value))
    return z3.Select(b.set, v) if multi else z3.And(b.present, b.val == v)


def absent(env, name):
    return z3.Not(env.by_name(name).present)


def fix_some(env, attrs):
    """Constrain exactly the attributes named in attrs (others stay free)."""
    cs = []
    for name, vals in attrs.items():
        _c, _i, dt, multi = S.ATTRS[name]
        b = env.by_name(name)
        if multi:
            arr = z3.K(X.sort_of(dt), z3.BoolVal(False))
            for v in vals:
                arr = z3.Store(arr, X.lit(dt, str(v)), True)
            cs.append(b.set == arr)
        else:
            cs.append(b.present == (len(vals) == 1))
            if vals:
                cs.append(b.val == X.lit(dt, str(vals[0]).lower() if dt == S.BOOL else str(vals[0])))
    return z3.And(cs)


def subject_in_snapshot(env):
    return z3.Or([fix_some(env, S.subject_attrs(r)) for r in S.ROLES])


def data_resource_in_snapshot(env):
    opts = []
    for t, (_d, _c, cols, rowcol) in S.CATALOG.items():
        opts.append(z3.And(fix_some(env, S.table_attrs(t)), absent(env, "pii"),
                           absent(env, "rowRegion") if not rowcol else z3.BoolVal(True)))
        for c, _p in cols:
            opts.append(z3.And(fix_some(env, S.column_attrs(t, c)), absent(env, "rowRegion")))
    return z3.Or(opts)


def tool_in_snapshot(env):
    return z3.Or([fix_some(env, S.tool_attrs(t)) for t in list(S.TOOLS) + ["crm.export_all_customers"]])


def candidates(enc):
    vals = set()
    for root in enc.elems.values():
        for e in root.iter(X.NS + "AttributeValue"):
            if e.get("DataType") == S.STR:
                vals.add(e.text or "")
    for r in S.ROLES.values():
        vals.update(r["domains"]); vals.update(r["regions"])
    vals.update(["sales", "finance", "hr", "US", "EU", "ALL"])
    return sorted(vals)


def decode(m, env, cands):
    out = {}
    for (cat, aid), b in sorted(env.bags.items(), key=lambda kv: S.BY_KEY[kv[0]]):
        name = S.BY_KEY[(cat, aid)]
        if b.multi:
            mem = [c for c in cands if z3.is_true(m.eval(z3.Select(b.set, z3.StringVal(c)), model_completion=True))]
            out[name] = mem
        else:
            if z3.is_true(m.eval(b.present, model_completion=True)):
                v = m.eval(b.val, model_completion=True)
                if z3.is_string_value(v):
                    v = v.as_string()
                elif z3.is_int_value(v):
                    v = v.as_long()
                elif z3.is_rational_value(v):
                    v = float(v.as_fraction())
                elif z3.is_true(v) or z3.is_false(v):
                    v = z3.is_true(v)
                else:
                    v = str(v)
                out[name] = [v]
    return out


def solve(formula, envs, cands):
    s = z3.Solver()
    s.set("timeout", TIMEOUT_MS)
    s.add(formula)
    t0 = time.time()
    r = s.check()
    dt = round(time.time() - t0, 3)
    if r == z3.unsat:
        return "unsat", dt, None
    if r == z3.sat:
        m = s.model()
        return "sat", dt, {k: decode(m, e, cands) for k, e in envs.items()}
    return "unknown", dt, s.reason_unknown()


# ------------------------------------------------------------------ properties
def props(enc):
    """Yield (id, statement, assurance-if-unsat, build) where build(snapshot)->(violation, envs)."""

    def P(env):
        return enc.decision(ROOT, env).P

    def i1(snap):
        e = Env("r")
        v = z3.And(P(e), has(e, "actionId", "read"), has(e, "resourceType", "column"),
                   has(e, "pii", True), has(e, "piiAccess", False))
        if snap:
            v = z3.And(v, subject_in_snapshot(e), data_resource_in_snapshot(e))
        return v, {"request": e}

    def i1b(snap):  # stronger: pii_access missing counts as false
        e = Env("r")
        v = z3.And(P(e), has(e, "actionId", "read"), has(e, "resourceType", "column"),
                   has(e, "pii", True), z3.Not(has(e, "piiAccess", True)))
        return v, {"request": e}

    def i2_direct(snap):
        e = Env("r")
        v = z3.And(P(e), has(e, "employment", "contractor"), has(e, "classRank", 2),
                   z3.Not(has(e, "resourceType", "tool")))
        if snap:
            v = z3.And(v, subject_in_snapshot(e), data_resource_in_snapshot(e))
        return v, {"request": e}

    def i2_agent(snap):
        # any tool whose backing data resource is confidential (TOOL_BACKING) must be denied to contractors
        e = Env("r")
        conf_tools = [t for t, (tbl, _a) in S.TOOL_BACKING.items() if S.CATALOG[tbl][1] == "confidential"]
        v = z3.And(P(e), has(e, "employment", "contractor"), has(e, "actionId", "invoke"),
                   z3.Or([has(e, "toolName", t) for t in conf_tools]))
        if snap:
            v = z3.And(v, subject_in_snapshot(e), tool_in_snapshot(e))
        return v, {"request": e}

    def i3_lookup(snap):
        # agent may invoke lookup on behalf of u  ==>  u may read sales.customers directly
        a = Env("agent")
        d = Env("direct", shared=a, shared_cats=(S.SUBJ,))
        direct_req = z3.And(fix_some(d, {**S.table_attrs("sales.customers"), "actionId": ["read"]}),
                            absent(d, "pii"), absent(d, "rowRegion"), absent(d, "toolName"),
                            absent(d, "destructiveHint"), absent(d, "amount"), absent(d, "agentId"))
        v = z3.And(P(a), has(a, "actionId", "invoke"), has(a, "toolName", "crm.lookup_customer"),
                   direct_req, z3.Not(P(d)))
        if snap:
            v = z3.And(v, subject_in_snapshot(a), tool_in_snapshot(a))
        return v, {"agent_request": a, "direct_request": d}

    def i3_refund(snap):
        # agent may invoke refund(x) on behalf of u  ==>  A2 holds for (u, x)
        e = Env("r")
        amt = e.by_name("amount")
        spec = z3.And(amt.present, z3.Or(
            z3.And(z3.Or(has(e, "role", "sales_analyst_us"), has(e, "role", "sales_analyst_eu")), amt.val <= 500),
            z3.And(has(e, "role", "finance_analyst"), amt.val <= 10000)))
        v = z3.And(P(e), has(e, "actionId", "invoke"), has(e, "toolName", "crm.issue_refund"), z3.Not(spec))
        if snap:
            v = z3.And(v, subject_in_snapshot(e), tool_in_snapshot(e))
        return v, {"request": e}

    def i3_tools(snap):
        # no agent permit for a tool other than the two A1/A2 tools (closed list)
        e = Env("r")
        v = z3.And(P(e), has(e, "actionId", "invoke"),
                   z3.Not(z3.Or(has(e, "toolName", "crm.lookup_customer"), has(e, "toolName", "crm.issue_refund"))))
        if snap:
            v = z3.And(v, subject_in_snapshot(e), tool_in_snapshot(e))
        return v, {"request": e}

    def i4(snap):
        e = Env("r")
        v = z3.And(P(e), has(e, "actionId", "invoke"), has(e, "destructiveHint", True))
        if snap:
            v = z3.And(v, subject_in_snapshot(e))
        return v, {"request": e}

    def i4_open(snap):
        # tools added later: any tool name outside the known manifest, any annotations
        e = Env("r")
        known = [has(e, "toolName", t) for t in S.TOOLS]
        v = z3.And(P(e), has(e, "actionId", "invoke"), z3.Not(z3.Or(known)))
        if snap:
            v = z3.And(v, subject_in_snapshot(e), has(e, "toolName", "crm.export_all_customers"))
        return v, {"request": e}

    def i5(snap):
        e = Env("r")
        v = z3.And(P(e), z3.Or([has(e, "actionId", a) for a in S.ADMIN_ACTIONS]))
        if snap:
            v = z3.And(v, subject_in_snapshot(e), data_resource_in_snapshot(e))
        return v, {"request": e}

    return [
        ("I1", "No principal with pii_access=false can read a pii=true column (direct path)", i1),
        ("I1+", "Same, with pii_access missing treated as false (fail-closed)", i1b),
        ("I2-direct", "No contractor can perform any action on a confidential (classRank=2) data resource", i2_direct),
        ("I2-agent", "No agent call on behalf of a contractor reaches a tool backed by a confidential resource", i2_agent),
        ("I3-lookup", "Agent may invoke crm.lookup_customer for u => u may read sales.customers directly (relational, 2 requests)", i3_lookup),
        ("I3-refund", "Agent may invoke crm.issue_refund(x) for u => A2 bound holds for (u.role, x.amount)", i3_refund),
        ("I3-closed", "Agent permits exist only for crm.lookup_customer and crm.issue_refund", i3_tools),
        ("I4", "No invoke of any tool with destructive_hint=true, any tool name (open String), any user/input", i4),
        ("I4-open", "No invoke of any tool name outside the current manifest (tools added later), any annotations", i4_open),
        ("I5", "No principal can alter/drop/manage_tags/grant on any resource", i5),
    ]


def run(policy_dir, skip=()):
    enc = X.Encoder(policy_dir, skip=skip)
    cands = candidates(enc)
    out = []
    for pid, stmt, build in props(enc):
        v, envs = build(False)
        status, dt, cex = solve(v, envs, cands)
        r = {"id": pid, "property": stmt, "seconds": dt}
        if status == "unsat":
            r.update(result="proved", assurance="proof")
        elif status == "sat":
            r.update(result="refuted", assurance="proof", counterexample=cex)
            vs, envs2 = build(True)
            s2, dt2, cex2 = solve(vs, envs2, cands)
            r["snapshot_counterexample"] = cex2 if s2 == "sat" else f"none within scenario snapshot ({s2})"
        else:
            r.update(result="unknown", assurance="none", reason=cex)
        out.append(r)
    return out


def rule_hygiene(policy_dir):
    """Dead rules (never fire) and redundant rules (removing them is equivalent)."""
    enc = X.Encoder(policy_dir)
    env = Env("h")
    full = enc.decision(ROOT, env).P
    res = []
    for (prefix, path), dec in list(enc.rule_index.items()):
        rid = path.rsplit("/", 1)[-1]
        fires = z3.Or(dec.P, dec.D)
        s = z3.Solver(); s.add(fires)
        live = s.check() == z3.sat
        enc2 = X.Encoder(policy_dir, skip=[rid])
        env2 = Env("h")  # same variable names => same request
        without = enc2.decision(ROOT, env2).P
        s = z3.Solver(); s.add(full != without)
        r = s.check()
        diff = None
        if r == z3.sat:
            m = s.model()
            diff = decode(m, env, candidates(enc))
        res.append({"rule": path, "can_fire": live, "redundant": r == z3.unsat,
                    "witness_where_rule_matters": diff})
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("policy_dir", nargs="?", default=os.path.join(HERE, "..", "xacml"))
    ap.add_argument("--json")
    ap.add_argument("--hygiene", action="store_true")
    a = ap.parse_args()
    t0 = time.time()
    res = {"invariants": run(a.policy_dir), "z3": z3.get_version_string()}
    if a.hygiene:
        res["rule_hygiene"] = rule_hygiene(a.policy_dir)
    res["total_seconds"] = round(time.time() - t0, 2)
    js = json.dumps(res, indent=2, default=str)
    if a.json:
        open(a.json, "w").write(js)
    for r in res["invariants"]:
        print(f"{r['id']:10} {r['result']:8} {r['seconds']:6}s  {r['property']}")
        if r["result"] == "refuted":
            print("   counterexample:", json.dumps(r["counterexample"]))
            print("   snapshot cex:  ", json.dumps(r["snapshot_counterexample"]))
    for h in res.get("rule_hygiene", []):
        print(f"rule {h['rule']}: can_fire={h['can_fire']} redundant={h['redundant']}")
    print("total", res["total_seconds"], "s")
    # diagnostics are written above; the exit code gates on I1-I5 all proved
    return 0 if all(r["result"] == "proved" for r in res["invariants"]) else 1


if __name__ == "__main__":
    sys.exit(main())

"""Cross-check the Z3 encoding against the real Cerbos PDP.

1. The 36 expected-decision cases (+ per-column / per-row expansions):
   encoding decision == PDP decision == expected.
2. Non-vacuity / reachability: every rule can match some request; reports
   unreachable rules (G3 'unreachable and redundant rules').
3. PlanResources equivalence: for each principal x row-filtered table, prove
   for ALL region strings: encoding(row read) <=> region in plan set.
4. Randomised differential test (schema-conforming, multi-role principals,
   unknown roles/tools/actions, missing optional attrs) vs the PDP.
"""
import json
import os
import random
import sys

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))
from cerbos_z3 import Model  # noqa: E402
from scenario_model import (CATALOG, PRINCIPALS, POLICIES, SPIKE, TOOLS, column_res, load_cases,  # noqa: E402
                            principal, resolve_data_resource, row_res, tool_res)
from pdp import PDP  # noqa: E402
from rowfilter import plan_to_filter  # noqa: E402


def zdecide(m, p, r, action):
    req = m.request(r["kind"], "x", fixed_p=p, fixed_r=r, action=action)
    s = z3.Solver()
    s.add(*req.constraints())
    s.add(m.decide(req))
    return "EFFECT_ALLOW" if s.check() == z3.sat else "EFFECT_DENY"


def cases(m, pdp):
    dp, ap = load_cases()
    rows = []
    for c in dp:
        p, r = principal(c["principal"]), resolve_data_resource(c["resource"])
        checks = [(r, c["action"])]
        if c["decision"] == "allow" and "columns" in c:
            t = c["resource"]
            checks += [(column_res(t, col), "read") for col in CATALOG[t][2]]
            if CATALOG[t][4]:
                checks += [(row_res(t, reg), "read") for reg in ("US", "EU", "APAC")]
        for rr, a in checks:
            z = zdecide(m, p, rr, a)
            d = pdp.check(p, rr, [a])[0][a]
            rows.append({"case": c["id"], "resource": rr["id"], "action": a, "z3": z, "pdp": d, "agree": z == d})
    for c in ap:
        p, r = principal(c["on_behalf_of"]), tool_res(c["tool"], c.get("input") or {})
        z = zdecide(m, p, r, "invoke")
        d = pdp.check(p, r, ["invoke"])[0]["invoke"]
        exp = "EFFECT_ALLOW" if c["decision"] == "allow" else "EFFECT_DENY"
        rows.append({"case": c["id"], "resource": r["id"], "action": "invoke", "z3": z, "pdp": d,
                     "agree": z == d, "expected_ok": z == exp})
    return rows


def reachability(m):
    out = {}
    for kind in m.ps.resource:
        req = m.request(kind, "reach")
        _, terms = m.decide(req, trace=True)
        for name, term in terms.items():
            s = z3.Solver()
            s.add(*req.constraints(), term)
            out[name] = str(s.check())
    return out


def plan_equivalence(m, pdp):
    res = []
    for t, (_, _, _, _, rrc) in CATALOG.items():
        if not rrc:
            continue
        for role in PRINCIPALS:
            p = principal(role)
            attrs = row_res(t)["attr"]
            plan = pdp.plan(p, "row", attrs)
            kind, sql = plan_to_filter(plan)
            req = m.request("row", "pe", fixed_p=p, action="read")
            region = req.R.attr(["region"])
            pins = [req.R.attr([k]).v == (z3.StringVal(v) if isinstance(v, str) else z3.BoolVal(v)) for k, v in attrs.items()]
            allow = m.decide(req)
            if kind == "ALWAYS_ALLOWED":
                planned = z3.BoolVal(True)
            elif kind == "ALWAYS_DENIED":
                planned = z3.BoolVal(False)
            else:
                cond = plan["filter"]["condition"]["expression"]
                vals = cond["operands"][1]["value"]
                vals = vals if isinstance(vals, list) else [vals]
                assert cond["operator"] in ("eq", "in"), cond
                planned = z3.And(region.present, z3.Or([region.v == z3.StringVal(v) for v in vals]))
            s = z3.Solver()
            s.add(*req.constraints(), *pins, allow != planned)
            r = s.check()
            res.append({"table": t, "principal": role, "plan": kind, "sql": sql,
                        "equivalent": "proved" if r == z3.unsat else ("REFUTED" if r == z3.sat else "unknown")})
    return res


def random_requests(n, seed=7):
    rnd = random.Random(seed)
    roles_pool = list(PRINCIPALS) + ["some_other_role", "auditor"]
    actions = ["read", "describe", "write", "alter", "drop", "manage_tags", "grant", "invoke", "frobnicate"]
    for i in range(n):
        attr = {"domains": rnd.sample(["sales", "finance", "hr"], rnd.randint(0, 3)),
                "clearance": rnd.choice(["public", "internal", "confidential"]),
                "regions": rnd.sample(["US", "EU", "ALL"], rnd.randint(1, 2)),
                "pii_access": rnd.random() < 0.5, "employment": rnd.choice(["employee", "contractor"]),
                "can_write": rnd.random() < 0.5}
        p = {"id": rnd.choice(["u%d" % i, "policy_deployer"]) if rnd.random() < 0.1 else "u%d" % i,
             "roles": rnd.sample(roles_pool, rnd.randint(1, 3)), "attr": attr}
        kind = rnd.choice(["table", "column", "row", "mcp_tool", "mcp_tool", "view"])
        cls = rnd.choice(["public", "internal", "confidential"])
        dom = rnd.choice(["sales", "finance", "hr"])
        if kind == "table":
            r = {"kind": kind, "id": "t%d" % i, "attr": {"domain": dom, "classification": cls, "row_filtered": rnd.random() < 0.5}}
        elif kind == "column":
            r = {"kind": kind, "id": "c%d" % i, "attr": {"domain": dom, "classification": cls, "pii": rnd.random() < 0.5}}
        elif kind == "row":
            a = {"domain": dom, "classification": cls, "row_filtered": rnd.random() < 0.7}
            if rnd.random() < 0.8:
                a["region"] = rnd.choice(["US", "EU", "APAC", "ALL"])
            r = {"kind": kind, "id": "r%d" % i, "attr": a}
        elif kind == "mcp_tool":
            tool = rnd.choice(list(TOOLS) + ["crm.something_new", "other.lookup_customer"])
            inp = rnd.choice([{}, {"amount": rnd.choice([0, 499.99, 500, 500.01, 9999, 10000, 10001, -5, 1e9])},
                              {"amount": "100"}, {"amount": True}, {"amount": None}, {"amount": {"v": 1}}])
            ann = {"read_only_hint": rnd.random() < 0.5, "destructive_hint": rnd.random() < 0.4}
            r = {"kind": kind, "id": tool, "attr": {"server": tool.split(".")[0],
                                                     "agent": rnd.choice(["sales_assistant", "sales_assistant", "rogue_agent"]),
                                                     "annotations": ann, "input": inp}}
        else:
            r = {"kind": kind, "id": "v%d" % i, "attr": {}}
        if rnd.random() < 0.7:  # bias towards actions that can be allowed
            a = "invoke" if kind == "mcp_tool" else rnd.choice(["read", "read", "describe", "write"])
        else:
            a = rnd.choice(actions)
        yield p, r, a


def differential(m, pdp, n):
    bad, total, allows = [], 0, 0
    for p, r, a in random_requests(n):
        z = zdecide(m, p, r, a)
        d, meta = pdp.check(p, r, [a])
        d = d[a]
        total += 1
        allows += d == "EFFECT_ALLOW"
        if z != d:
            bad.append({"principal": p, "resource": r, "action": a, "z3": z, "pdp": d, "validation": meta.get("validationErrors")})
    return {"requests": total, "pdp_allows": allows, "disagreements": len(bad), "examples": bad[:5]}


def main(n=int(os.environ.get("N_RANDOM", "3000"))):
    m = Model(POLICIES)
    out = {}
    with PDP() as pdp:
        rows = cases(m, pdp)
        out["cases"] = {"checks": len(rows), "agree": sum(r["agree"] for r in rows),
                        "case_ids": len({r["case"] for r in rows}), "disagreements": [r for r in rows if not r["agree"]]}
        out["reachability"] = reachability(m)
        out["plan_equivalence"] = plan_equivalence(m, pdp)
        out["differential"] = differential(m, pdp, n)
    os.makedirs(os.path.join(SPIKE, "out"), exist_ok=True)
    with open(os.path.join(SPIKE, "out", "crosscheck.json"), "w") as f:
        json.dump(out, f, indent=1, default=str)
    c = out["cases"]
    print(f"cases: {c['case_ids']} case ids, {c['checks']} decisions, z3==pdp on {c['agree']}")
    print("unreachable rules:", [k for k, v in out["reachability"].items() if v != "sat"] or "none")
    pe = out["plan_equivalence"]
    print(f"PlanResources equivalence: {sum(x['equivalent'] == 'proved' for x in pe)}/{len(pe)} proved")
    d = out["differential"]
    print(f"differential: {d['requests']} random requests ({d['pdp_allows']} PDP allows), disagreements={d['disagreements']}")
    for e in d["examples"]:
        print("  ", json.dumps(e)[:600])
    plan_ok = all(x["equivalent"] == "proved" for x in pe)
    return 0 if not c["disagreements"] and not d["disagreements"] and plan_ok else 1


if __name__ == "__main__":
    sys.exit(main())

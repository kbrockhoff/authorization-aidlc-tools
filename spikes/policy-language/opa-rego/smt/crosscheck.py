"""Cross-check the SMT encoding against OPA.

1. All 36 expected-decision cases: decision (both planes) and, for allowed
   table reads, the readable column set (via the `columns` partial set rule).
2. Random differential testing: N random inputs per plane, including missing
   attributes, wrong JSON types and out-of-enum strings.
Writes out/crosscheck.json.
"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

import z3

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harness  # noqa: E402
from harness import spike  # noqa: E402


def smt_decision(prog, pkg, inp) -> bool:
    ctx = harness.context(prog, pkg, "untyped")
    allow = ctx.rule_value(pkg, "allow").ok()
    return harness.decide(ctx, allow, harness.pin(ctx, "input", inp))


def smt_columns(prog, inp) -> list[str]:
    cols = []
    for c in inp["resource"].get("columns", []):
        ctx = harness.context(prog, "authz.data_plane", "untyped")
        env, key, succ = ctx.partial_set_condition("authz.data_plane", "columns")
        elem = next(v.node for v in env.values() if v.node is not None and "[e" in v.node.path)
        pins = harness.pin(ctx, "input", inp) + harness.pin(ctx, elem.path, c)
        if harness.decide(ctx, succ, pins):
            cols.append(c["name"])
    return sorted(cols)


VALUES = {
    "str": ["sales", "finance", "hr", "public", "internal", "confidential", "US", "EU", "ALL",
            "employee", "contractor", "read", "describe", "write", "alter", "grant", "table", "column",
            "sales_analyst_us", "finance_analyst", "crm.issue_refund", "crm.lookup_customer",
            "crm.delete_customer", "crm.export", "sales_assistant", "other", ""],
}


def rnd_scalar(r: random.Random):
    k = r.random()
    if k < 0.6:
        return r.choice(VALUES["str"])
    if k < 0.75:
        return r.choice([True, False])
    if k < 0.9:
        return r.choice([0, 1, 499.99, 500, 500.01, 9999, 10000, 10001, -5, 1e6])
    if k < 0.95:
        return None
    return {"x": 1}


def rnd_list(r):
    if r.random() < 0.1:
        return rnd_scalar(r)   # wrong type
    return r.sample(["sales", "finance", "hr", "US", "EU", "ALL", "other"], r.randint(0, 3))


def maybe(r, d, k, v, p=0.85):
    if r.random() < p:
        d[k] = v


def rnd_principal(r):
    p = {}
    maybe(r, p, "role", r.choice(["sales_analyst_us", "sales_analyst_eu", "finance_analyst", "hr_partner", "x"]))
    maybe(r, p, "domains", rnd_list(r))
    maybe(r, p, "clearance", r.choice(["public", "internal", "confidential", "secret"]) if r.random() < .9 else rnd_scalar(r))
    maybe(r, p, "regions", rnd_list(r))
    maybe(r, p, "pii_access", r.choice([True, False]) if r.random() < .85 else rnd_scalar(r))
    maybe(r, p, "employment", r.choice(["employee", "contractor"]) if r.random() < .85 else rnd_scalar(r))
    maybe(r, p, "can_write", r.choice([True, False]) if r.random() < .85 else rnd_scalar(r))
    return p


def realistic_data_input(r):
    """A catalog principal/resource pair, then 0-2 random perturbations."""
    tables = spike.CATALOG["catalog"]["tables"]
    t = r.choice(list(tables))
    names = [t] + [f"{t}.{c['name']}" for c in tables[t]["columns"]]
    inp = {"principal": dict(r.choice(list(spike.CATALOG["principals"].values()))),
           "action": r.choice(["read", "read", "describe", "write", "alter", "grant"]),
           "resource": spike.resource_attrs(r.choice(names))}
    for _ in range(r.randint(0, 2)):
        tgt = r.choice(["principal", "resource"])
        k = r.choice(list(inp[tgt]))
        if r.random() < .5:
            del inp[tgt][k]
        else:
            inp[tgt][k] = rnd_scalar(r) if r.random() < .5 else rnd_list(r)
    return inp


def realistic_agent_input(r):
    c = dict(r.choice(spike.expected_cases()["agent_plane"]))
    c["on_behalf_of"] = r.choice(list(spike.CATALOG["principals"]))
    c["input"] = dict(c.get("input", {}))
    if c["tool"] == "crm.issue_refund":
        c["input"]["amount"] = r.choice([0, 1, 499.99, 500, 500.0001, 9999.5, 10000, 10001, -1, None, True, "100"])
    inp = spike.agent_input(c)
    inp["user"] = dict(inp["user"])
    for _ in range(r.randint(0, 2)):
        k = r.choice(list(inp["user"]))
        if r.random() < .5:
            del inp["user"][k]
        else:
            inp["user"][k] = rnd_scalar(r)
    return inp


def rnd_data_input(r):
    if r.random() < .5:
        return realistic_data_input(r)
    res = {}
    maybe(r, res, "kind", r.choice(["table", "column"]))
    maybe(r, res, "domain", r.choice(["sales", "finance", "hr", "other"]))
    maybe(r, res, "classification", r.choice(["public", "internal", "confidential", "x"]) if r.random() < .9 else rnd_scalar(r))
    maybe(r, res, "pii", r.choice([True, False]) if r.random() < .8 else rnd_scalar(r), p=.6)
    inp = {}
    maybe(r, inp, "principal", rnd_principal(r), p=.97)
    maybe(r, inp, "action", r.choice(["read", "describe", "write", "alter", "drop", "manage_tags", "grant", "x"]), p=.95)
    maybe(r, inp, "resource", res, p=.97)
    return inp


def rnd_agent_input(r):
    if r.random() < .5:
        return realistic_agent_input(r)
    tool = {}
    maybe(r, tool, "server", "crm")
    maybe(r, tool, "name", r.choice(["crm.lookup_customer", "crm.issue_refund", "crm.delete_customer", "crm.export_all_customers"]))
    ann = {}
    maybe(r, ann, "destructive_hint", r.choice([True, False]) if r.random() < .85 else rnd_scalar(r), p=.5)
    maybe(r, ann, "read_only_hint", r.choice([True, False]), p=.5)
    maybe(r, tool, "annotations", ann, p=.8)
    args = {}
    maybe(r, args, "amount", rnd_scalar(r) if r.random() < .4 else r.choice([0, 10, 500, 500.01, 9999, 10000, 10001, -1]), p=.8)
    inp = {}
    maybe(r, inp, "agent", {"id": r.choice(["sales_assistant", "other"])}, p=.95)
    maybe(r, inp, "user", rnd_principal(r), p=.95)
    maybe(r, inp, "tool", tool, p=.97)
    maybe(r, inp, "args", args, p=.9)
    return inp


def main(n_random: int = 300, seed: int = 7) -> int:
    prog = harness.program()
    exp = spike.expected_cases()
    out = {"cases": [], "random": {}}
    with spike.opa_server() as opa:
        for c in exp["data_plane"]:
            inp = spike.data_input(c)
            o = opa.data("authz/data_plane", inp)
            s_allow = smt_decision(prog, "authz.data_plane", inp)
            row = {"id": c["id"], "opa": bool(o.get("allow")), "smt": s_allow}
            if inp["resource"]["kind"] == "table" and c["action"] == "read":
                row["opa_columns"] = sorted(o.get("columns", []))
                row["smt_columns"] = smt_columns(prog, inp) if s_allow else []
            row["agree"] = row["opa"] == row["smt"] and row.get("opa_columns") == row.get("smt_columns")
            out["cases"].append(row)
        for c in exp["agent_plane"]:
            inp = spike.agent_input(c)
            o = opa.data("authz/agent", inp)
            s_allow = smt_decision(prog, "authz.agent", inp)
            out["cases"].append({"id": c["id"], "opa": bool(o.get("allow")), "smt": s_allow,
                                 "agree": bool(o.get("allow")) == s_allow})
        r = random.Random(seed)
        for pkg, path, gen in (("authz.data_plane", "authz/data_plane", rnd_data_input),
                               ("authz.agent", "authz/agent", rnd_agent_input)):
            agree, allows, mism = 0, 0, []
            for _ in range(n_random):
                inp = gen(r)
                o = bool(opa.data(path, inp).get("allow"))
                s = smt_decision(prog, pkg, inp)
                allows += o
                if o == s:
                    agree += 1
                else:
                    mism.append({"input": inp, "opa": o, "smt": s})
            out["random"][pkg] = {"n": n_random, "agree": agree, "opa_allows": allows, "mismatches": mism[:10]}
    spike.OUT.mkdir(exist_ok=True)
    (spike.OUT / "crosscheck.json").write_text(json.dumps(out, indent=2))
    ok_cases = sum(c["agree"] for c in out["cases"])
    print(f"36-case cross-check: {ok_cases}/{len(out['cases'])} agree (decisions + column sets)")
    for c in out["cases"]:
        if not c["agree"]:
            print("  DISAGREE", c)
    for pkg, rr in out["random"].items():
        print(f"random differential {pkg}: {rr['agree']}/{rr['n']} agree ({rr['opa_allows']} OPA allows)")
        for m in rr["mismatches"][:3]:
            print("  MISMATCH", json.dumps(m))
    total_ok = ok_cases == len(out["cases"]) and all(rr["agree"] == rr["n"] for rr in out["random"].values())
    return 0 if total_ok else 1


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 300))

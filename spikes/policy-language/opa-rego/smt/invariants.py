"""Prove invariants I1-I5 (+ structural checks) for a Rego policy directory.

Every claim is checked in two input modes:
  schema  - inputs satisfy the JSON schemas (required fields present,
            types and enums as declared): the PEP validates input.
  untyped - any JSON at all (missing fields, wrong types, unknown strings).
A claim is `proved` when Z3 returns unsat for its negation (all values of
every attribute, all tool names, all amounts). `refuted` comes with a
counterexample that is replayed against OPA to confirm it.

Usage: python smt/invariants.py [policy_dir] [--out file]
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import z3

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harness  # noqa: E402
from harness import spike  # noqa: E402
from rego2smt import STR, Unsupported, const  # noqa: E402

DP, AG = "authz.data_plane", "authz.agent"
TABLES = spike.CATALOG["catalog"]["tables"]


def s_eq(v, lit):
    """v is defined, a string, and equal to lit."""
    return z3.And(v.d, v.ty == STR, v.s == z3.StringVal(lit))


def b_true(v):
    return z3.And(v.d, v.ty == 1, v.b)


def node(ctx, path):
    cur = ctx.input
    for p in path.split(".")[1:]:
        cur = cur.child(p)
    return cur.value()


def run_claim(results, inv, desc, mode, build, smt_dir, replay=None):
    """build(ctx_factory) -> (ctxs, claim, extra, roots). Records the result."""
    t0 = time.time()
    try:
        ctx, claim, extra, roots = build(mode)
    except Unsupported as e:
        results.append({"invariant": inv, "claim": desc, "mode": mode, "result": "unsupported", "detail": str(e)})
        return
    status, model, smt2 = harness.prove(ctx, claim, desc, extra)
    rec = {"invariant": inv, "claim": desc, "mode": mode, "result": status,
           "seconds": round(time.time() - t0, 3)}
    if smt_dir:
        import hashlib
        fn = f"{inv}-{mode}-{hashlib.sha1(desc.encode()).hexdigest()[:8]}.smt2"
        (smt_dir / fn).write_text(smt2)
        rec["smt2"] = fn
    if status == "refuted":
        cx = {r: ctx.model_to_json(model, r, {"strings": harness.HINT_STRINGS}) for r in roots}
        rec["counterexample"] = _clean(cx)
        if replay:
            rec["replay"] = replay(rec["counterexample"])
            if rec["replay"] is not None:
                rp = rec["replay"]
                hit = rp["opa_allow"] and ("opa_columns" not in rp or
                                           rec["counterexample"].get("element", {}).get("name") in rp["opa_columns"])
                rec["replay"]["confirmed_by_opa"] = bool(hit)
    results.append(rec)


def _clean(x):
    if isinstance(x, dict):
        return {k: _clean(v) for k, v in x.items() if repr(v) != "<missing>"}
    return x


def check(policy_dir: Path, smt_dir: Path | None = None, opa=None, modes=("schema", "untyped")) -> list[dict]:
    prog = harness.program(policy_dir)
    results: list[dict] = []

    def dp(mode, prefix="dp:"):
        ctx = harness.context(prog, DP, mode)
        ctx.prefix = prefix
        return ctx

    def replay_dp(cx):
        inp = cx["input"]
        if opa is None:
            return None
        return {"opa_allow": bool(opa.data("authz/data_plane", inp).get("allow"))}

    def replay_dp_cols(cx):
        if opa is None:
            return None
        inp = cx["input"]
        el = dict(cx.get("element", {}))
        el.setdefault("name", "c0")
        cx["element"] = el
        inp.setdefault("resource", {})["columns"] = [el]
        r = opa.data("authz/data_plane", inp)
        return {"opa_allow": bool(r.get("allow")), "opa_columns": r.get("columns", []), "input": inp}

    def replay_ag(cx):
        if opa is None:
            return None
        return {"opa_allow": bool(opa.data("authz/agent", cx["input"]).get("allow"))}

    # Contexts are created fresh per claim (prefix is set before any node).
    def fresh(pkg, mode, prefix):
        from rego2smt import Context
        return Context(prog, mode=mode, schema=harness.SCHEMAS[pkg], prefix=prefix)

    for mode in modes:
        # ---------------- I1 direct: PII column read
        def i1_direct(mode):
            ctx = fresh(DP, mode, "")
            allow = ctx.rule_value(DP, "allow").ok()
            pre = z3.And(z3.Not(b_true(node(ctx, "input.principal.pii_access"))),
                         s_eq(node(ctx, "input.action"), "read"),
                         s_eq(node(ctx, "input.resource.kind"), "column"),
                         b_true(node(ctx, "input.resource.pii")))
            return ctx, z3.Implies(pre, z3.Not(allow)), [], ["input"]
        run_claim(results, "I1", "direct: pii_access != true => cannot read a pii=true column", mode, i1_direct, smt_dir, replay_dp)

        # ---------------- I1 table read: no pii column in the returned column set
        def i1_table(mode):
            ctx = fresh(DP, mode, "")
            env, key, succ = ctx.partial_set_condition(DP, "columns")
            elem = next(v.node for v in env.values() if v.node is not None and "[e" in v.node.path)
            pre = z3.And(z3.Not(b_true(node(ctx, "input.principal.pii_access"))),
                         b_true(elem.child("pii").value()))
            # rename the element root so the counterexample can be rebuilt
            ctx.nodes["element"] = elem
            return ctx, z3.Implies(pre, z3.Not(succ)), [], ["input", "element"]
        run_claim(results, "I1", "table read: pii_access != true => no pii=true column in `columns`", mode, i1_table, smt_dir, replay_dp_cols)

        # ---------------- I1 agent path: lookup_customer exposes no PII column
        def i1_agent(mode):
            ctx = fresh(AG, mode, "")
            allow = ctx.rule_value(AG, "allow").ok()
            user = node(ctx, "input.user")
            t = TABLES["sales.customers"]
            pii_cols = [c for c in t["columns"] if c.get("pii")]
            col_allowed = [ctx.call("authz.core", "allowed", [user, const("read"), const(
                {"kind": "column", "domain": t["domain"], "classification": t["classification"], "pii": True})]).ok()
                for _ in pii_cols]
            pre = z3.And(allow, z3.Not(b_true(node(ctx, "input.user.pii_access"))))
            return ctx, z3.Implies(pre, z3.Not(z3.Or(*col_allowed))), [], ["input"]
        run_claim(results, "I1", "agent: allowed tool call by a user without pii_access => user cannot read any pii column it reaches (sales.customers)", mode, i1_agent, smt_dir, replay_ag)

        # ---------------- I2 direct
        def i2_direct(mode):
            ctx = fresh(DP, mode, "")
            allow = ctx.rule_value(DP, "allow").ok()
            pre = z3.And(s_eq(node(ctx, "input.principal.employment"), "contractor"),
                         s_eq(node(ctx, "input.resource.classification"), "confidential"))
            return ctx, z3.Implies(pre, z3.Not(allow)), [], ["input"]
        run_claim(results, "I2", "direct: contractor => no action on confidential resources", mode, i2_direct, smt_dir, replay_dp)

        # ---------------- I2 agent: tools touching confidential data, and unknown tools
        def i2_agent(mode):
            ctx = fresh(AG, mode, "")
            allow = ctx.rule_value(AG, "allow").ok()
            name = node(ctx, "input.tool.name")
            non_conf = [n for n, t in spike.CATALOG["tools"].items()
                        if all(TABLES[x]["classification"] != "confidential"
                               for v in t.get("data", {}).values() for x in v)]
            touches_conf = z3.And(*[z3.Not(s_eq(name, n)) for n in non_conf])
            pre = z3.And(s_eq(node(ctx, "input.user.employment"), "contractor"), touches_conf)
            return ctx, z3.Implies(pre, z3.Not(allow)), [], ["input"]
        run_claim(results, "I2", "agent: contractor => no call to any tool except those whose data manifest is non-confidential (unknown tools included)", mode, i2_agent, smt_dir, replay_ag)

        # ---------------- I3 cross-plane: agent allow(lookup) => data_plane.allow(user, read, sales.customers)
        def i3(mode):
            ag = fresh(AG, mode, "ag:")
            a_allow = ag.rule_value(AG, "allow").ok()
            dctx = fresh(DP, mode, "dp:")
            d_allow = dctx.rule_value(DP, "allow").ok()
            link = [s_eq(node(dctx, "input.action"), "read")]
            link += harness.pin(dctx, "input.resource", TABLES["sales.customers"])
            # link every principal attribute either side mentions
            for f in set(ag.nodes["input.user"].children) | set(dctx.nodes["input.principal"].children) | \
                    {"domains", "clearance", "employment", "pii_access", "regions", "can_write", "role"}:
                a, d = ag.nodes["input.user"].child(f), dctx.nodes["input.principal"].child(f)
                link += [a.dv == d.dv, a.tyv == d.tyv, a.bv == d.bv, a.nv == d.nv, a.sv == d.sv, a.setv == d.setv]
            link += [ag.nodes["input.user"].dv == dctx.nodes["input.principal"].dv,
                     ag.nodes["input.user"].tyv == dctx.nodes["input.principal"].tyv]
            # re-pin after linking created nodes
            link += harness.pin(dctx, "input.resource", TABLES["sales.customers"])
            ag.constraints += dctx.constraints
            pre = z3.And(a_allow, s_eq(node(ag, "input.tool.name"), "crm.lookup_customer"))
            return ag, z3.Implies(pre, d_allow), link, ["input"]
        run_claim(results, "I3", "cross-plane: agent may call lookup_customer for u => data plane allows u read sales.customers", mode, i3, smt_dir, replay_ag)

        def i3_tools(mode):
            ctx = fresh(AG, mode, "")
            allow = ctx.rule_value(AG, "allow").ok()
            name = node(ctx, "input.tool.name")
            return ctx, z3.Implies(allow, z3.Or(s_eq(name, "crm.lookup_customer"), s_eq(name, "crm.issue_refund"))), [], ["input"]
        run_claim(results, "I3", "only tools with an A1/A2 rule can ever be allowed", mode, i3_tools, smt_dir, replay_ag)

        # ---------------- I4
        def i4(mode):
            ctx = fresh(AG, mode, "")
            allow = ctx.rule_value(AG, "allow").ok()
            pre = b_true(node(ctx, "input.tool.annotations.destructive_hint"))
            return ctx, z3.Implies(pre, z3.Not(allow)), [], ["input"]
        run_claim(results, "I4", "destructive_hint == true => deny, for every tool name (open set), user and input", mode, i4, smt_dir, replay_ag)

        def i4_name(mode):
            ctx = fresh(AG, mode, "")
            allow = ctx.rule_value(AG, "allow").ok()
            pre = s_eq(node(ctx, "input.tool.name"), "crm.delete_customer")
            return ctx, z3.Implies(pre, z3.Not(allow)), [], ["input"]
        run_claim(results, "I4", "delete_customer denied even if its annotation is missing or misstated", mode, i4_name, smt_dir, replay_ag)

        # ---------------- I5
        def i5(mode):
            ctx = fresh(DP, mode, "")
            allow = ctx.rule_value(DP, "allow").ok()
            act = node(ctx, "input.action")
            pre = z3.Or(*[s_eq(act, a) for a in ("alter", "drop", "manage_tags", "grant")])
            return ctx, z3.Implies(pre, z3.Not(allow)), [], ["input"]
        run_claim(results, "I5", "admin actions are never allowed (any principal, any resource)", mode, i5, smt_dir, replay_dp)

    return results


def observations(policy_dir: Path, opa=None) -> list[dict]:
    """Properties the scenario does NOT require; reported as findings."""
    from rego2smt import Context
    prog = harness.program(policy_dir)
    out = []

    def go(desc, pkg, mode, f, path):
        ctx = Context(prog, mode=mode, schema=harness.SCHEMAS[pkg])
        claim = f(ctx)
        st, m, _ = harness.prove(ctx, claim, desc)
        rec = {"claim": desc, "mode": mode, "result": st}
        if m is not None:
            cx = _clean(ctx.model_to_json(m, "input", {"strings": harness.HINT_STRINGS}))
            rec["counterexample"] = cx
            if opa:
                rec["replay"] = {"opa_allow": bool(opa.data(path, cx).get("allow"))}
        out.append(rec)

    go("refund amounts are non-negative", AG, "schema",
       lambda c: z3.Implies(z3.And(c.rule_value(AG, "allow").ok(), s_eq(node(c, "input.tool.name"), "crm.issue_refund")),
                            node(c, "input.args.amount").n >= 0), "authz/agent")
    go("a contractor (by attribute) can never issue a refund", AG, "schema",
       lambda c: z3.Implies(s_eq(node(c, "input.user.employment"), "contractor"),
                            z3.Not(z3.And(c.rule_value(AG, "allow").ok(), s_eq(node(c, "input.tool.name"), "crm.issue_refund")))),
       "authz/agent")
    go("missing employment attribute never widens access (P6 fail-closed)", DP, "untyped",
       lambda c: z3.Implies(z3.And(z3.Not(node(c, "input.principal.employment").d),
                                   s_eq(node(c, "input.resource.classification"), "confidential")),
                            z3.Not(c.rule_value(DP, "allow").ok())), "authz/data_plane")
    return out


def rule_hygiene(policy_dir: Path) -> list[dict]:
    """G3 checks: dead (unsatisfiable) and redundant permit clauses, and
    eval_conflict_error freedom."""
    from rego2smt import Context
    prog = harness.program(policy_dir)
    out = []
    for pkg, name, nargs in (("authz.core", "permit", 3), ("authz.core", "deny", 3), ("authz.agent", "permit", 0), ("authz.agent", "deny", 0)):
        if (pkg, name) not in prog.rules:
            continue
        ctx = Context(prog, mode="schema", schema=harness.SCHEMAS[AG if pkg == "authz.agent" else DP])
        args = None
        if nargs:
            args = [ctx.sym("p").value(), ctx.sym("a").value(), ctx.sym("r").value()]
        cl = ctx.clause_conditions(pkg, name, args)
        for i, (loc, c) in enumerate(cl):
            s = z3.Solver()
            s.add(*ctx.constraints, c)
            reachable = s.check() == z3.sat
            others = z3.Or(*[o for j, (_, o) in enumerate(cl) if j != i]) if len(cl) > 1 else z3.BoolVal(False)
            s2 = z3.Solver()
            s2.add(*ctx.constraints, c, z3.Not(others))
            redundant = s2.check() == z3.unsat
            out.append({"rule": f"{pkg}.{name}", "clause": loc, "reachable": reachable, "redundant": redundant})
    # Conflict errors: complete rules with >1 distinct head value
    conflicts = []
    for (pkg, name), r in prog.rules.items():
        vals = {json.dumps({k: v for k, v in c["head"].get("value", {}).items() if k != "location"}, sort_keys=True)
                for c in r.clauses if "value" in c["head"]}
        if len(vals) > 1:
            conflicts.append(f"{pkg}.{name}")
    out.append({"rule": "eval_conflict_error", "complete_rules_with_multiple_values": conflicts,
                "result": "proved impossible (no complete rule has two distinct head values)" if not conflicts
                else "needs per-pair exclusivity proof (not implemented)"})
    return out


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    policy = Path(args[0]) if args else spike.POLICY
    smt_dir = spike.OUT / "smt"
    import shutil
    shutil.rmtree(smt_dir, ignore_errors=True)
    smt_dir.mkdir(parents=True, exist_ok=True)
    with spike.opa_server(policy) as opa:
        t0 = time.time()
        res = check(policy, smt_dir, opa)
        obs = observations(policy, opa)
        hyg = rule_hygiene(policy)
        dt = time.time() - t0
    doc = {"policy": str(policy), "z3": z3.get_version_string(), "seconds": round(dt, 2),
           "invariants": res, "observations": obs, "hygiene": hyg}
    (spike.OUT / "invariants.json").write_text(json.dumps(doc, indent=2))
    for r in res:
        cx = f"  cx={json.dumps(r.get('counterexample'))} replay={r.get('replay')}" if r["result"] == "refuted" else ""
        print(f"{r['invariant']} [{r['mode']:7}] {r['result']:11} {r['claim']}{cx}")
    print("-- observations")
    for o in obs:
        print(f"[{o['mode']}] {o['result']:8} {o['claim']} {json.dumps(o.get('counterexample'))} {o.get('replay')}")
    print("-- hygiene")
    for h in hyg:
        print(h)
    print(f"total {dt:.1f}s")
    return 0 if all(r["result"] == "proved" for r in res) else 1


if __name__ == "__main__":
    sys.exit(main())

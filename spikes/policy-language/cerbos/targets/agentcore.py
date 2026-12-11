"""Prototype: Cerbos `mcp_tool` policy -> Amazon Bedrock AgentCore Policy (Cedar)
plus an I6 soundness check (Z3 proof attempt + Cedar CLI differential test).

Translation (per source rule; one Cedar statement per AgentCore policy):
  R.id == "crm.t"            -> scope  action == AgentCore::Action::"crm___t"
  R.attr.agent == "a"        -> scope  resource == AgentCore::Gateway::"<gateway ARN of agent a>"
  R.attr.annotations.*       -> resolved at COMPILE TIME against the tool manifest
                                (Cedar requests carry no MCP annotations)
  roles [r..]                -> principal.getTag("roles") like "*\"r\"*"
  P.attr.x (string)          -> principal.getTag("x")            (JWT claim -> string tag)
  "v" in P.attr.list         -> principal.getTag("list") like "*\"v\"*"   (JSON-text array claim)
  C.rank[P.attr.x] <= k      -> finite expansion over the enum
  R.attr.input.p             -> context.input.p ; numbers -> decimal(...)
CEL error semantics are preserved by compiling each condition to the Cedar
predicate "evaluates to true WITHOUT error" (Tt) / "to false without error"
(Tf); every tag/context access is guarded by hasTag/has, so no generated
Cedar expression can raise an error (an erroring forbid would fail open).
"""
import itertools
import json
import os
import subprocess
import sys
import tempfile

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
SPIKE = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SPIKE, "scripts"), os.path.join(SPIKE, "verify")]
from cerbos_z3 import Model, PolicySet, cel_src, parse_cel  # noqa: E402
from scenario_model import AGENT, POLICIES, PRINCIPALS, TOOLS, load_cases, principal, tool_res  # noqa: E402

GW = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/{}-gw"
CEDAR = os.path.join(SPIKE, ".tools", "cargo", "bin", "cedar")
GATEWAY_INVENTORY = [AGENT]  # one gateway per agent (ASM-GW)
ENUMS = {"clearance": ["public", "internal", "confidential"], "employment": ["employee", "contractor"]}


class Untranslatable(Exception):
    pass


# ---------------------------------------------------------- IR (Tt / Tf)
def _flat(tag, xs):
    out = []
    for x in xs:
        out.extend(x[1:] if x[0] == tag else [x])
    return out


def AND(*xs):
    xs = list(dict.fromkeys(x for x in _flat("and", xs) if x != ("true",)))
    if ("false",) in xs:
        return ("false",)
    return xs[0] if len(xs) == 1 else (("true",) if not xs else ("and",) + tuple(xs))


def OR(*xs):
    xs = [x for x in _flat("or", xs) if x != ("false",)]
    if ("true",) in xs:
        return ("true",)
    return xs[0] if len(xs) == 1 else (("false",) if not xs else ("or",) + tuple(xs))


class Tr:
    def __init__(self, consts, vdefs):
        self.consts, self.vdefs = consts, vdefs
        self.scope = {}

    def const(self, e):
        """Fold constants / literals; returns python value or raises KeyError."""
        if e[0] == "lit":
            return e[1]
        if e[0] == "sel":
            path = []
            x = e
            while x[0] == "sel":
                path.append(x[2])
                x = x[1]
            if x == ("id", "constants"):
                cur = self.consts
                for k in reversed(path):
                    cur = cur[k]
                return cur
        if e[0] == "list" and all(i[0] == "lit" for i in e[1]):
            return [i[1] for i in e[1]]
        raise KeyError

    def isconst(self, e):
        try:
            self.const(e)
            return True
        except (KeyError, TypeError):
            return False

    def path(self, e):
        f = []
        while e[0] == "sel":
            f.append(e[2])
            e = e[1]
        return (e[1] if e[0] == "id" else None), list(reversed(f))

    def tt(self, e):
        return self.t(e, True)

    def tf(self, e):
        return self.t(e, False)

    def t(self, e, want):
        op = e[0]
        if self.isconst(e):
            v = self.const(e)
            if not isinstance(v, bool):
                raise Untranslatable(f"non-boolean constant {v!r}")
            return ("true",) if v == want else ("false",)
        if op == "sel" and self.path(e)[0] == "variables":
            return self.t(parse_cel(cel_src(self.vdefs[self.path(e)[1][0]])), want)
        if op == "and":
            return AND(self.t(e[1], True), self.t(e[2], True)) if want else OR(self.t(e[1], False), self.t(e[2], False))
        if op == "or":
            return OR(self.t(e[1], True), self.t(e[2], True)) if want else AND(self.t(e[1], False), self.t(e[2], False))
        if op == "not":
            return self.t(e[1], not want)
        if op == "has":
            root, f = self.path(e[1])
            if root == "resource" and f[:2] == ["attr", "input"] and len(f) == 3:
                a = ("ctxHas", f[2])
                return a if want else ("not", a)
            raise Untranslatable(f"has() on {root}.{'.'.join(f)}")
        if op in ("==", "!="):
            a, b = e[1], e[2]
            if self.isconst(a):
                a, b = b, a
            if self.isconst(a) and self.isconst(b):
                r = (self.const(a) == self.const(b)) == (op == "==")
                return ("true",) if r == want else ("false",)
            if not self.isconst(b):
                raise Untranslatable("comparison of two non-constant terms")
            v = self.const(b)
            root, f = self.path(a)
            positive = (op == "==") == want
            if root == "resource" and f == ["id"]:
                return ("toolIs", v) if positive else ("not", ("toolIs", v))
            if root == "resource" and f == ["attr", "agent"]:
                return ("agentIs", v) if positive else ("not", ("agentIs", v))
            if root == "resource" and f[:2] == ["attr", "annotations"]:
                return ("annotation", f[2], v, positive)
            if root == "principal" and f[0] == "attr" and len(f) == 2 and isinstance(v, str):
                eq = ("tagEq", f[1], v)
                return AND(("hasTag", f[1]), eq if positive else ("not", eq))
            if root == "principal" and f[0] == "attr" and len(f) == 2 and isinstance(v, bool):
                eq = ("tagEq", f[1], "true" if v else "false")  # booleans stringified
                return AND(("hasTag", f[1]), eq if positive else ("not", eq))
            if root == "resource" and f[:2] == ["attr", "server"]:
                raise Untranslatable("server attribute: no Cedar counterpart (the gateway target is part of the action name)")
            raise Untranslatable(f"equality on {root}.{'.'.join(f)}")
        if op == "in":
            x, coll = e[1], e[2]
            root, f = self.path(coll)
            if self.isconst(x) and root == "principal" and len(f) == 2 and f[0] == "attr":
                lk = ("tagLike", f[1], f'*"{self.const(x)}"*')
                return AND(("hasTag", f[1]), lk if want else ("not", lk))
            raise Untranslatable("`in` form")
        if op in ("<", "<=", ">", ">="):
            a, b = e[1], e[2]
            if a[0] == "idx" and self.isconst(b):
                # C.map[P.attr.x] OP k  -> finite expansion over the map keys
                m = self.const(a[1])
                if self.isconst(a[2]):
                    r = {"<": int.__lt__, "<=": int.__le__, ">": int.__gt__, ">=": int.__ge__}[op](int(m[self.const(a[2])]), int(self.const(b)))
                    return ("true",) if r == want else ("false",)
                root, f = self.path(a[2])
                if root != "principal" or len(f) != 2:
                    raise Untranslatable("map index on non-principal attribute")
                k = float(self.const(b))
                cmp = {"<": float.__lt__, "<=": float.__le__, ">": float.__gt__, ">=": float.__ge__}[op]
                keys = [key for key, val in m.items() if cmp(float(val), k) == want]
                return AND(("hasTag", f[1]), OR(*[("tagEq", f[1], key) for key in keys]))
            if self.isconst(a) and self.isconst(b) and a[0] == "idx":
                pass
            if a[0] == "idx" and b[0] == "idx" and self.isconst(b):
                pass
            if a[0] == "idx" or b[0] == "idx":
                # rank[const] <= rank[P.attr.x]: flip to the constant-index form
                if b[0] == "idx" and a[0] == "idx" and self.isconst(a[2]):
                    m = self.const(a[1])
                    flip = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}[op]
                    return self.t((flip, b, ("lit", m[self.const(a[2])])), want)
                raise Untranslatable("map index comparison form")
            root, f = self.path(a)
            if root == "resource" and f[:2] == ["attr", "input"] and len(f) == 3 and self.isconst(b):
                c = ("decCmp", f[2], op, float(self.const(b)))
                return AND(("ctxHas", f[2]), c if want else ("not", c))
            raise Untranslatable(f"ordering on {root}.{'.'.join(f)}")
        raise Untranslatable(f"op {op}")


def roles_ir(roles):
    if "*" in roles:
        return ("true",)
    return AND(("hasTag", "roles"), OR(*[("tagLike", "roles", f'*"{r}"*') for r in roles]))


def split_scope(ir):
    """Pull toolIs/agentIs conjuncts into the Cedar scope."""
    parts = list(ir[1:]) if ir[0] == "and" else [ir]
    tools = [p[1] for p in parts if p[0] == "toolIs"]
    agents = [p[1] for p in parts if p[0] == "agentIs"]
    rest = [p for p in parts if p[0] not in ("toolIs", "agentIs")]
    return tools, agents, AND(*rest) if rest else ("true",)


def resolve_annotations(ir, tool):
    """Replace annotation atoms by their compile-time value for `tool`."""
    if ir[0] == "annotation":
        _, key, val, positive = ir
        return ("true",) if (TOOLS[tool][key] == val) == positive else ("false",)
    if ir[0] in ("and", "or"):
        xs = [resolve_annotations(x, tool) for x in ir[1:]]
        return AND(*xs) if ir[0] == "and" else OR(*xs)
    if ir[0] == "not" and ir[1][0] == "annotation":
        return resolve_annotations(("annotation",) + ir[1][1:3] + (not ir[1][3],), tool)
    return ir


def has_annotation(ir):
    return ir[0] == "annotation" or (ir[0] in ("and", "or", "not") and any(has_annotation(x) for x in ir[1:] if isinstance(x, tuple)))


def translate(policy_dir=POLICIES):
    ps = PolicySet(policy_dir)
    pol = ps.resource["mcp_tool"]
    consts = {}
    for n in (pol.get("constants") or {}).get("import", []):
        consts.update(ps.consts[n])
    vdefs = dict((pol.get("variables") or {}).get("local", {}))
    stmts, untrans = [], []
    for r in pol["rules"]:
        if "invoke" not in r["actions"] and "*" not in r["actions"]:
            continue
        tr = Tr(consts, vdefs)
        try:
            cond = tr.tt(parse_cel(cel_src(r["condition"]["match"]["expr"]))) if r.get("condition") else ("true",)
            ir = AND(roles_ir(r.get("roles", [])), cond)
            if r.get("derivedRoles"):
                raise Untranslatable("derivedRoles not supported by this prototype")
        except Untranslatable as e:
            untrans.append({"rule": r["name"], "effect": r["effect"], "reason": str(e),
                            "consequence": "permit omitted (fail closed)" if r["effect"] == "EFFECT_ALLOW" else "BLOCKING: a deny cannot be dropped"})
            continue
        tools, agents, when = split_scope(ir)
        effect = "permit" if r["effect"] == "EFFECT_ALLOW" else "forbid"
        if not tools:
            if not has_annotation(when):
                if effect == "permit":
                    untrans.append({"rule": r["name"], "effect": r["effect"], "reason": "permit not pinned to a tool: would need `resource is AgentCore::Gateway` (all gateways/targets, 8b.2)", "consequence": "permit omitted (fail closed)"})
                    continue
                tools = list(TOOLS)
            else:
                tools = list(TOOLS)  # compile-time annotation resolution
        for tool in tools:
            w = resolve_annotations(when, tool) if tool in TOOLS else when
            if w == ("false",):
                continue
            # rule not pinned to an agent -> one statement per gateway in the inventory
            for ag in (agents or GATEWAY_INVENTORY):
              stmts.append({"id": f"{r['name']}__{tool.replace('.', '_')}__{ag}", "source_rule": f"mcp_tool.yaml#{r['name']}",
                          "effect": effect, "tool": tool, "agents": [ag], "when": w,
                          "note": "annotation resolved at compile time from tools/list snapshot" if has_annotation(when) else None})
    # principal policies: explicit decisions are final in Cerbos. Only
    # unconditional DENY on all actions/resources is supported here.
    for pid, pp in ps.principal.items():
        for rr in pp.get("rules", []):
            for a in rr["actions"]:
                if rr["resource"] in ("*", "mcp_tool") and a["action"] == "*" and a["effect"] == "EFFECT_DENY" and not a.get("condition"):
                    stmts.append({"id": f"principal_{pid}__{a.get('name', 'deny')}", "source_rule": f"{pp['_file']}#{a.get('name')}",
                                  "effect": "forbid", "tool": None, "principal": pid, "agents": [], "when": ("true",)})
                else:
                    untrans.append({"rule": f"{pp['_file']}#{a.get('name')}", "reason": "principal-policy form not supported",
                                    "consequence": "BLOCKING" if a["effect"] == "EFFECT_DENY" else "permit omitted (fail closed)"})
    return stmts, untrans


# ----------------------------------------------------------------- render
def cedar_expr(ir):
    op = ir[0]
    if op == "true":
        return "true"
    if op == "false":
        return "false"
    if op == "and":
        return "(" + " && ".join(cedar_expr(x) for x in ir[1:]) + ")"
    if op == "or":
        return "(" + " || ".join(cedar_expr(x) for x in ir[1:]) + ")"
    if op == "not":
        return "!(" + cedar_expr(ir[1]) + ")"
    if op == "hasTag":
        return f'principal.hasTag("{ir[1]}")'
    if op == "tagEq":
        return f'principal.getTag("{ir[1]}") == "{ir[2]}"'
    if op == "tagLike":
        pat = ir[2].replace('"', '\\"')
        return f'principal.getTag("{ir[1]}") like "{pat}"'
    if op == "ctxHas":
        return f"context.input has {ir[1]}"
    if op == "decCmp":
        fn = {"<": "lessThan", "<=": "lessThanOrEqual", ">": "greaterThan", ">=": "greaterThanOrEqual"}[ir[2]]
        return f'context.input.{ir[1]}.{fn}(decimal("{ir[3]:.4f}"))'
    raise ValueError(ir)


def render(stmts):
    out = []
    for s in stmts:
        if s.get("principal"):
            out.append(f'@id("{s["id"]}")\n@source("{s["source_rule"]}")\nforbid(\n  principal == AgentCore::OAuthUser::"{s["principal"]}",\n'
                       f'  action,\n  resource is AgentCore::Gateway\n);\n')
            continue
        action = f'AgentCore::Action::"{s["tool"].replace(".", "___", 1)}"'
        # AgentCore: a specific action must be paired with `resource ==` one gateway ARN
        res = f'resource == AgentCore::Gateway::"{GW.format(s["agents"][0])}"'
        out.append(f'@id("{s["id"]}")\n@source("{s["source_rule"]}")\n{s["effect"]}(\n  principal is AgentCore::OAuthUser,\n'
                   f'  action == {action},\n  {res}\n)\nwhen {{ {cedar_expr(s["when"])} }};\n')
    return "\n".join(out)


# ------------------------------------------------------ claims (ASM-CLAIMS)
def claims(p):
    """End-user JWT claims as AgentCore string tags (JSON text for arrays)."""
    a = p["attr"]
    return {"roles": json.dumps(p["roles"]), "domains": json.dumps(a["domains"]), "clearance": a["clearance"],
            "employment": a["employment"], "regions": json.dumps(a["regions"]),
            "pii_access": str(a["pii_access"]).lower(), "can_write": str(a["can_write"]).lower()}


# -------------------------------------------------- Cedar semantics in Z3
def trunc4(x):
    """Gateway JSON number -> Cedar decimal: truncated to 4 places (ASM-DEC)."""
    s = x * 10000
    return z3.If(s >= 0, z3.ToReal(z3.ToInt(s)), -z3.ToReal(z3.ToInt(-s))) / 10000


def cedar_z3(ir, tags, inp):
    op = ir[0]
    if op == "true":
        return z3.BoolVal(True)
    if op == "false":
        return z3.BoolVal(False)
    if op == "and":
        return z3.And([cedar_z3(x, tags, inp) for x in ir[1:]])
    if op == "or":
        return z3.Or([cedar_z3(x, tags, inp) for x in ir[1:]])
    if op == "not":
        return z3.Not(cedar_z3(ir[1], tags, inp))
    if op == "hasTag":
        return tags[ir[1]][0]
    if op == "tagEq":
        return tags[ir[1]][1] == z3.StringVal(ir[2])
    if op == "tagLike":
        pat = ir[2]
        assert pat.startswith("*") and pat.endswith("*") and "*" not in pat[1:-1]
        members = tags[ir[1]][2] if len(tags[ir[1]]) > 2 else None
        inner = pat[1:-1]
        if members is not None and inner.startswith('"') and inner.endswith('"') and '"' not in inner[1:-1]:
            # ASM-CLAIMS-LIKE: the tag is the canonical JSON text of an array of
            # quote-free strings, so  like "*\"v\"*"  <=>  v is an element.
            return members.get(inner[1:-1], z3.BoolVal(False))
        return z3.Contains(tags[ir[1]][1], z3.StringVal(inner))
    if op == "ctxHas":
        return inp[ir[1]].present
    if op == "decCmp":
        d = trunc4(inp[ir[1]].num)
        k = z3.RealVal(str(ir[3]))
        return {"<": d < k, "<=": d <= k, ">": d > k, ">=": d >= k}[ir[2]]
    raise ValueError(ir)


def json_text(members):
    """Symbolic JSON-array text of a subset: '["a","b"]' (order fixed)."""
    s = z3.StringVal("[")
    for name, b in members:
        s = z3.Concat(s, z3.If(b, z3.StringVal(f'"{name}",'), z3.StringVal("")))
    return z3.Concat(s, z3.StringVal("]"))


def soundness(stmts, assume_4dp, policy_dir=POLICIES):
    """Prove: for all principals/roles/tools/inputs, Cedar ALLOW => Cerbos ALLOW."""
    m = Model(policy_dir)
    req = m.request("mcp_tool", "ac", action="invoke")
    P, R = req.P, req.R
    tags = {}
    for k in ("clearance", "employment"):
        a = P.attr([k])
        tags[k] = (a.present, a.v)
    for k in ("domains", "regions"):
        a = P.attr([k])
        tags[k] = (a.present, json_text(sorted(a.v.items())), dict(a.v))
    tags["roles"] = (z3.BoolVal(True), json_text([(r if r != "__other__" else "zz_other_role", b) for r, b in sorted(req.roles.items())]),
                     {r: b for r, b in req.roles.items() if r != "__other__"})
    for k in ("pii_access", "can_write"):
        a = P.attr([k])
        tags[k] = (a.present, z3.If(a.v, z3.StringVal("true"), z3.StringVal("false")))
    amount = R.attr(["input", "amount"])
    inp = {"amount": amount}
    assumptions = [R.attr(["input"]).present,
                   z3.Implies(amount.present, amount.tag == 0)]  # ASM-TOOLSCHEMA: amount is a JSON number
    if assume_4dp:
        assumptions.append(z3.Implies(amount.present, trunc4(amount.num) == amount.num))
    # tool manifest: known tools have fixed annotations; agent <-> gateway
    known = []
    for t, ann in TOOLS.items():
        known.append(z3.And(R.id == z3.StringVal(t),
                            R.attr(["annotations", "read_only_hint"]).v == ann["read_only_hint"],
                            R.attr(["annotations", "destructive_hint"]).v == ann["destructive_hint"]))
    assumptions.append(z3.Or(known + [z3.And([R.id != z3.StringVal(t) for t in TOOLS])]))
    permits, forbids = [], []
    for s in stmts:
        if s.get("principal"):
            forbids.append(P.id == z3.StringVal(s["principal"]))  # OAuthUser id = JWT sub = Cerbos principal id (ASM-CLAIMS)
            continue
        scope = z3.And(R.id == z3.StringVal(s["tool"]),
                       z3.Or([R.attr(["agent"]).v == z3.StringVal(a) for a in s["agents"]]) if s["agents"] else z3.BoolVal(True))
        term = z3.And(scope, cedar_z3(s["when"], tags, inp))
        (permits if s["effect"] == "permit" else forbids).append(term)
    cedar_allow = z3.And(z3.Or(permits) if permits else z3.BoolVal(False), z3.Not(z3.Or(forbids) if forbids else z3.BoolVal(False)))
    cerbos_allow = m.decide(req)
    s = z3.Solver()
    s.set("timeout", 120000)
    s.add(*req.constraints(), *assumptions, cedar_allow, z3.Not(cerbos_allow))
    r = s.check()
    out = {"assumes_amount_at_most_4dp": assume_4dp, "result": {"unsat": "proved", "sat": "refuted", "unknown": "unknown"}[str(r)]}
    if r == z3.sat:
        mdl = s.model()
        out["counterexample"] = {"principal_id": str(mdl.eval(P.id, model_completion=True)).strip('"'), "tool": str(mdl.eval(R.id)).strip('"'), "roles": sorted(k for k, b in req.roles.items() if z3.is_true(mdl.eval(b, model_completion=True))),
                                 "amount": str(mdl.eval(amount.num, model_completion=True).as_decimal(8)),
                                 "cedar_sees": str(mdl.eval(trunc4(amount.num), model_completion=True).as_decimal(8))}
    # completeness direction (informational): Cerbos ALLOW => Cedar ALLOW
    s2 = z3.Solver()
    s2.set("timeout", 120000)
    s2.add(*req.constraints(), *assumptions, z3.Not(cedar_allow), cerbos_allow)
    out["complete"] = "proved" if s2.check() == z3.unsat else "gap"
    return out


# ---------------------------------------------------------- Cedar CLI diff
def cedar_cli_case(policies_file, p, tool, inp):
    entities = [{"uid": {"type": "AgentCore::OAuthUser", "id": p["id"]}, "attrs": {}, "parents": [], "tags": claims(p)},
                {"uid": {"type": "AgentCore::Gateway", "id": GW.format(AGENT)}, "attrs": {}, "parents": []}]
    ctx = {"input": {k: ({"__extn": {"fn": "decimal", "arg": f"{float(v):.4f}"}} if isinstance(v, (int, float)) and not isinstance(v, bool) else v)
                     for k, v in inp.items()}}
    with tempfile.TemporaryDirectory() as d:
        ef, cf = os.path.join(d, "e.json"), os.path.join(d, "c.json")
        json.dump(entities, open(ef, "w"))
        json.dump(ctx, open(cf, "w"))
        r = subprocess.run([CEDAR, "authorize", "--policies", policies_file, "--entities", ef, "--context", cf,
                            "--principal", f'AgentCore::OAuthUser::"{p["id"]}"',
                            "--action", f'AgentCore::Action::"{tool.replace(".", "___", 1)}"',
                            "--resource", f'AgentCore::Gateway::"{GW.format(AGENT)}"'], capture_output=True, text=True)
    out = r.stdout.strip().splitlines()
    return out[0] if out else ("ERROR " + r.stderr.strip()[:200])


def main():
    stmts, untrans = translate()
    text = render(stmts)
    pf = os.path.join(HERE, "agentcore_policies.cedar")
    open(pf, "w").write("// GENERATED by targets/agentcore.py from policies/mcp_tool.yaml\n"
                        "// Assumptions: ASM-CLAIMS (claims roles/domains/clearance/employment), ASM-DEC, ASM-TOOLSCHEMA\n\n" + text)
    v = subprocess.run([CEDAR, "check-parse", "--policies", pf], capture_output=True, text=True)
    res = {"statements": len(stmts), "untranslatable": untrans, "cedar_check_parse": (v.stdout + v.stderr).strip() or f"exit {v.returncode}",
           "soundness_raw_decimal": soundness(stmts, False), "soundness_assume_4dp": soundness(stmts, True)}
    # differential: 12 agent cases + amount edge cases, Cedar CLI vs Cerbos PDP
    sys.path.insert(0, os.path.join(SPIKE, "scripts"))
    from pdp import PDP
    _, ap = load_cases()
    reqs = [(principal(c["on_behalf_of"]), c["tool"], c.get("input") or {}, c["id"], c["decision"]) for c in ap]
    for role in PRINCIPALS:
        for tool in TOOLS:
            for inp in ({}, {"amount": 500}, {"amount": 500.0001}, {"amount": 10000}, {"amount": 10000.5}, {"customer_id": "C-1"}):
                reqs.append((principal(role), tool, inp, None, None))
    rows, agree = [], 0
    with PDP() as pdp:
        for p, tool, inp, cid, exp in reqs:
            c = cedar_cli_case(pf, p, tool, inp)
            cerb = pdp.check(p, tool_res(tool, inp), ["invoke"])[0]["invoke"]
            ok = (c == "ALLOW") == (cerb == "EFFECT_ALLOW")
            agree += ok
            rows.append({"case": cid, "principal": p["id"], "tool": tool, "input": inp, "cedar": c, "cerbos": cerb, "agree": ok,
                         "expected": exp})
    res["differential"] = {"requests": len(rows), "agree": agree,
                           "scenario_cases_pass": sum(1 for r in rows if r["case"] and (r["cedar"] == "ALLOW") == (r["expected"] == "allow")),
                           "disagreements": [r for r in rows if not r["agree"]][:10]}
    json.dump(res, open(os.path.join(SPIKE, "out", "agentcore_i6.json"), "w"), indent=1, default=str)
    print(text)
    print(json.dumps({k: v for k, v in res.items() if k != "differential"}, indent=1, default=str))
    d = res["differential"]
    print(f"differential: {d['agree']}/{d['requests']} agree; scenario agent cases passing on Cedar: {d['scenario_cases_pass']}/12")
    for x in d["disagreements"]:
        print("  ", x)


if __name__ == "__main__":
    main()

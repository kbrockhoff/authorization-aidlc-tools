"""AgentCore Policy (Cedar) prototype: XACML agent-plane rules -> Cedar, with
  * partial evaluation of resource attributes against the MCP tool manifest
    (Cedar on AgentCore cannot see tool annotations; the action is the tool),
  * error guards so XACML Indeterminate semantics are preserved:
      permit:  when { ok && cond }      (Indeterminate{P} -> no permit)
      forbid:  when { !ok || cond }     (Indeterminate{D} -> Deny under our root)
  * subject attributes -> JWT-claim string tags (principal.getTag),
  * tool input -> context.input.<param> (decimal for numbers, `has` guards).

Then:
  * runs the 12 agent cases through the Cedar CLI (cedar-policy-cli 4.15.0),
  * proves soundness (Cedar allow ⊆ XACML Permit) with Z3, modelling the claim
    encoding and AgentCore's JSON number -> decimal truncation (4 places).

Two variants are emitted:
  exact: bound `amount <= 500`   (matches T-010 boundary)
  sound: bound tightened so that truncation cannot widen access (loses x in [499.99995.., 500])
"""
import argparse
import json
import os
import subprocess
import sys
from decimal import Decimal

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
SPIKE = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SPIKE, "scripts"))
sys.path.insert(0, os.path.join(SPIKE, "smt"))
import cases as C  # noqa: E402
import scenario as S  # noqa: E402
import xacml_smt as X  # noqa: E402

GATEWAY = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw"
CEDAR = os.path.join(SPIKE, ".tools", "cedar", "bin", "cedar")
NS = X.NS

# subject attribute -> JWT claim (string tag). Assumption: the IdP emits these claims.
CLAIM = {"role": "role", "domains": "domains", "clearanceRank": "clearance", "regions": "regions",
         "piiAccess": "pii_access", "employment": "employment", "canWrite": "can_write", "agentId": "client_id"}


class Untranslatable(Exception):
    pass


# Cedar AST: ("lit", bool) | ("tag_eq", claim, str) | ("tag_has", claim) | ("tag_like_json_member", claim, str)
#            ("in_has", param) | ("in_le", param, Decimal) | ("and", a, b) | ("or", a, b) | ("not", a)
def cand(a, b):
    if a == ("lit", True):
        return b
    if b == ("lit", True):
        return a
    if ("lit", False) in (a, b):
        return ("lit", False)
    return ("and", a, b)


def cor(a, b):
    if a == ("lit", False):
        return b
    if b == ("lit", False):
        return a
    if ("lit", True) in (a, b):
        return ("lit", True)
    return ("or", a, b)


def cnot(a):
    if a[0] == "lit":
        return ("lit", not a[1])
    return ("not", a)


class Translator:
    """Translate a rule (target + condition) for one known tool into (ok, cond) Cedar ASTs."""

    def __init__(self, tool, sound_decimal):
        self.tool, self.sound = tool, sound_decimal
        self.res = S.tool_attrs(tool) if tool else {"resourceType": ["tool"]}
        self.res["actionId"] = ["invoke"]

    def designator(self, d):
        name = S.BY_KEY.get((d.get("Category"), d.get("AttributeId")))
        mbp = d.get("MustBePresent") == "true"
        return name, mbp

    def is_static(self, name):
        return name in ("toolName", "destructiveHint", "resourceType", "actionId", "resourceId")

    def static_vals(self, name):
        if name == "toolName" and self.tool is None:
            raise Untranslatable("rule depends on tool name for an unknown tool")
        return self.res.get(name, [])

    def match(self, m):
        fid = m.get("MatchId").rsplit(":", 1)[1]
        lv = m.find(NS + "AttributeValue").text
        name, mbp = self.designator(m.find(NS + "AttributeDesignator"))
        if self.is_static(name):
            vals = [str(v).lower() if isinstance(v, bool) else str(v) for v in self.static_vals(name)]
            if fid.endswith("-equal"):
                return ("lit", not (mbp and not vals)), ("lit", lv in vals)
            raise Untranslatable(f"static match {fid}")
        if name in CLAIM and fid == "string-equal":
            c = CLAIM[name]
            ok = ("tag_has", c) if mbp else ("lit", True)
            if name in ("domains", "regions"):
                return ok, cand(("tag_has", c), ("tag_like_json_member", c, lv))
            return ok, cand(("tag_has", c), ("tag_eq", c, lv))
        raise Untranslatable(f"match on {name} with {fid}")

    def target(self, t):
        ok, cond = ("lit", True), ("lit", True)
        if t is None:
            return ok, cond
        for ao in t.findall(NS + "AnyOf"):
            aok, acond = ("lit", True), ("lit", False)
            for al in ao.findall(NS + "AllOf"):
                lok, lcond = ("lit", True), ("lit", True)
                for m in al.findall(NS + "Match"):
                    o, c = self.match(m)
                    lok, lcond = cand(lok, o), cand(lcond, c)
                aok, acond = cand(aok, lok), cor(acond, lcond)
            ok, cond = cand(ok, aok), cand(cond, acond)
        return ok, cond

    def expr(self, e):
        """Returns (ok, value). value is a Cedar AST for booleans, or ('rank', claim) / ('amount', param) / ('const', v)."""
        tag = e.tag.replace(NS, "")
        if tag == "AttributeValue":
            dt, txt = e.get("DataType"), e.text
            if dt == S.BOOL:
                return ("lit", True), ("lit", txt == "true")
            return ("lit", True), ("const", txt)
        if tag == "AttributeDesignator":
            name, mbp = self.designator(e)
            return ("lit", True), ("bag", name, mbp)
        fid = e.get("FunctionId").rsplit(":", 1)[1]
        args = [self.expr(c) for c in e if c.tag != NS + "Description"]
        oks = ("lit", True)
        for o, _v in args:
            oks = cand(oks, o)
        vals = [v for _o, v in args]
        if fid == "and":
            out = ("lit", True)
            for v in vals:
                out = cand(out, v)
            return oks, out
        if fid == "or":
            out = ("lit", False)
            for v in vals:
                out = cor(out, v)
            return oks, out
        if fid == "not":
            return oks, cnot(vals[0])
        if fid.endswith("-one-and-only"):
            (_k, name, mbp) = vals[0]
            if self.is_static(name):
                sv = self.static_vals(name)
                return (("lit", len(sv) == 1), ("const", sv[0] if sv else None))
            if name == "clearanceRank":
                return cand(oks, ("tag_has", "clearance")), ("rank", "clearance")
            if name == "amount":
                return cand(oks, ("in_has", "amount")), ("amount", "amount")
            raise Untranslatable(f"one-and-only on {name}")
        if fid.endswith("-is-in"):
            const, bag = vals
            (_k, name, mbp) = bag
            c = const[1]
            if self.is_static(name):
                sv = [str(v).lower() if isinstance(v, bool) else str(v) for v in self.static_vals(name)]
                cv = str(c).lower() if isinstance(c, bool) else str(c)
                return cand(oks, ("lit", not (mbp and not sv))), ("lit", cv in sv)
            if name not in CLAIM:
                raise Untranslatable(f"is-in on {name}")
            claim = CLAIM[name]
            ok = cand(oks, ("tag_has", claim)) if mbp else oks
            if name in ("domains", "regions"):
                return ok, cand(("tag_has", claim), ("tag_like_json_member", claim, c))
            cv = str(c).lower() if isinstance(c, bool) else c
            return ok, cand(("tag_has", claim), ("tag_eq", claim, cv))
        if fid in ("integer-less-than-or-equal", "integer-greater-than-or-equal", "integer-equal"):
            a, b = vals
            if fid == "integer-greater-than-or-equal":
                a, b, fid = b, a, "integer-less-than-or-equal"
            # rank comparisons: enumerate the finite clearance domain (public/internal/confidential)
            if a[0] == "const" and b[0] == "rank":
                ok_ranks = [r for r in range(3) if (int(a[1]) <= r if fid.endswith("or-equal") else int(a[1]) == r)]
            elif a[0] == "rank" and b[0] == "const":
                ok_ranks = [r for r in range(3) if (r <= int(b[1]) if fid.endswith("or-equal") else r == int(b[1]))]
            else:
                raise Untranslatable(f"{fid} on {a}, {b}")
            claim = (a if a[0] == "rank" else b)[1]
            out = ("lit", False)
            for r in ok_ranks:
                out = cor(out, ("tag_eq", claim, S.RANK_NAME[r]))
            return oks, out
        if fid == "double-less-than-or-equal":
            a, b = vals
            if a[0] == "amount" and b[0] == "const":
                bound = Decimal(b[1])
                if self.sound:
                    # truncation to 4 places maps (bound, bound+0.0001) onto bound; tighten by one ulp of decimal(4)
                    bound = bound - Decimal("0.0001")
                return oks, ("in_le", a[1], bound)
            raise Untranslatable(f"{fid} on {a}, {b}")
        raise Untranslatable(f"function {fid}")


def cedar_text(a):
    k = a[0]
    if k == "lit":
        return "true" if a[1] else "false"
    if k == "tag_has":
        return f'principal.hasTag("{a[1]}")'
    if k == "tag_eq":
        return f'principal.getTag("{a[1]}") == "{a[2]}"'
    if k == "tag_like_json_member":
        return f'principal.getTag("{a[1]}") like "*\\"{a[2]}\\"*"'
    if k == "in_has":
        return f"context.input has {a[1]}"
    if k == "in_le":
        return f'context.input.{a[1]}.lessThanOrEqual(decimal("{a[2]:.4f}"))'
    if k == "and":
        return f"({cedar_text(a[1])} && {cedar_text(a[2])})"
    if k == "or":
        return f"({cedar_text(a[1])} || {cedar_text(a[2])})"
    if k == "not":
        return f"!({cedar_text(a[1])})"
    raise ValueError(a)


def action_of(tool):
    tgt, name = tool.split(".", 1)
    return f'AgentCore::Action::"{tgt}___{name}"'


def translate(policy_dir, sound):
    enc = X.Encoder(policy_dir)
    ap = enc.elems["urn:example:scn:policy:agent-plane"]
    # root is deny-unless-permit over deny-overrides: identical to Cedar's default-deny + forbid-overrides
    assert ap.get("RuleCombiningAlgId").endswith("deny-overrides")
    policies, untrans = [], []
    for rule in ap.findall(NS + "Rule"):
        rid = rule.get("RuleId").rsplit("/", 1)[-1]
        eff = rule.get("Effect")
        emitted = False
        for tool in S.TOOLS:
            tr = Translator(tool, sound)
            try:
                tok, tcond = tr.target(rule.find(NS + "Target"))
                c = rule.find(NS + "Condition")
                cok, ccond = tr.expr(list(c)[0]) if c is not None else (("lit", True), ("lit", True))
            except Untranslatable as ex:
                untrans.append({"rule": rid, "tool": tool, "reason": str(ex)})
                continue
            ok, cond = cand(tok, cok), cand(tcond, ccond)
            body = cand(ok, cond) if eff == "Permit" else cor(cnot(ok), cond)
            if body == ("lit", False):
                continue
            emitted = True
            kw = "permit" if eff == "Permit" else "forbid"
            when = "" if body == ("lit", True) else f"\nwhen {{ {cedar_text(body)} }}"
            text = (f'@id("{rid}__{tool.split(".", 1)[1]}")\n@source("alfa/policy.alfa#{rid}")\n'
                    f'{kw}(\n  principal is AgentCore::OAuthUser,\n  action == {action_of(tool)},\n'
                    f'  resource == AgentCore::Gateway::"{GATEWAY}"\n){when};')
            policies.append({"id": f"{rid}__{tool.split('.', 1)[1]}", "source_rule": rid, "effect": kw, "tool": tool,
                             "ast": body, "cedar": text, "enforcementMode": "ACTIVE"})
        if not emitted and not any(u["rule"] == rid for u in untrans):
            untrans.append({"rule": rid, "reason": "rule matches no tool in the current manifest (no Cedar emitted)"})
    plan = {"target": "aws-bedrock-agentcore-policy", "variant": "sound" if sound else "exact",
            "policy_engine": {"name": "crm-policy-engine"},
            "gateway_attachment": {"gateway": GATEWAY, "mode": "ENFORCE"},
            "policies": [{k: v for k, v in p.items() if k != "ast"} for p in policies],
            "untranslatable": untrans,
            "assumptions": [
                "End user arrives as AgentCore::OAuthUser; JWT claims role, domains (JSON array), clearance (public|internal|confidential), employment, pii_access, client_id (= agent id) become string tags",
                "domains claim is a JSON array of plain identifiers, so `like \"*\\\"sales\\\"*\"` is exact membership (values contain no quotes)",
                "iss is pinned by the gateway's inbound authorizer (not repeated in each policy)",
                "Tool annotations (destructive_hint) are resolved at compile time from the MCP manifest; a re-annotated or new tool requires recompilation",
                "JSON number -> Cedar decimal is truncated to 4 decimal places (docs/research/agentcore-policy.md §3.4)",
                "Engine attached in ENFORCE mode, all policies ACTIVE (checked as target defect Y3)",
            ]}
    return plan, policies


# ------------------------------------------------------------------ Cedar CLI run on the 12 agent cases
def cedar_cases(policy_text, outdir):
    exp = C.load_expected()
    rows = []
    pfile = os.path.join(outdir, "policies.cedar")
    for c in exp["agent_plane"]:
        r = S.ROLES[c["on_behalf_of"]]
        tags = {"role": c["on_behalf_of"], "domains": json.dumps(r["domains"]), "clearance": r["clearance"],
                "regions": json.dumps(r["regions"]), "pii_access": str(r["pii_access"]).lower(),
                "employment": r["employment"], "can_write": str(r["can_write"]).lower(), "client_id": S.AGENT,
                "iss": "https://idp.example.com"}
        ents = [{"uid": {"type": "AgentCore::OAuthUser", "id": f"user-{c['id']}"}, "attrs": {}, "parents": [], "tags": tags},
                {"uid": {"type": "AgentCore::Gateway", "id": GATEWAY}, "attrs": {}, "parents": []}]
        inp = {}
        for k, v in (c.get("input") or {}).items():
            inp[k] = {"__extn": {"fn": "decimal", "arg": f"{Decimal(str(v)):.4f}"}} if isinstance(v, (int, float)) else v
        req = {"principal": f'AgentCore::OAuthUser::"user-{c["id"]}"', "action": action_of(c["tool"]),
               "resource": f'AgentCore::Gateway::"{GATEWAY}"', "context": {"input": inp}}
        ef, rf = os.path.join(outdir, f"_ent_{c['id']}.json"), os.path.join(outdir, f"_req_{c['id']}.json")
        json.dump(ents, open(ef, "w")); json.dump(req, open(rf, "w"))
        p = subprocess.run([CEDAR, "authorize", "--policies", pfile, "--entities", ef, "--request-json", rf], capture_output=True, text=True)
        os.remove(ef); os.remove(rf)
        dec = "allow" if p.stdout.strip().startswith("ALLOW") else "deny"
        rows.append({"id": c["id"], "expected": c["decision"], "cedar": dec, "pass": dec == c["decision"],
                     "cli": p.stdout.strip().splitlines()[0] if p.stdout.strip() else p.stderr.strip()[:200]})
    return rows


# ------------------------------------------------------------------ Z3 soundness: Cedar allow ⊆ XACML Permit
def trunc4(x):
    # truncation toward zero to 4 decimal places
    t = z3.ToInt(z3.If(x >= 0, x, -x) * 10000)
    return z3.If(x >= 0, t, -t) / z3.RealVal(10000)


def soundness(policy_dir, policies, mode="ENFORCE"):
    enc = X.Encoder(policy_dir)
    e = X.Env("r")
    tool = z3.String("tool")  # open set of tool names
    known = list(S.TOOLS)
    # XACML side request shape for an agent call
    shape = [X.Env.by_name(e, "actionId").present, e.by_name("actionId").val == z3.StringVal("invoke"),
             e.by_name("resourceType").present, e.by_name("resourceType").val == z3.StringVal("tool"),
             e.by_name("toolName").present, e.by_name("toolName").val == tool]
    dh = e.by_name("destructiveHint")
    for t in known:  # PIP supplies manifest annotations for known tools; unknown tools: free
        shape.append(z3.Implies(tool == z3.StringVal(t), z3.And(dh.present, dh.val == z3.BoolVal(S.TOOLS[t]["destructive_hint"]))))
    xp = enc.decision(X.ROOT, e).P

    # claim model linked to XACML subject attributes
    def tag_has(c):
        name = {v: k for k, v in CLAIM.items()}[c]
        b = e.by_name(name)
        return z3.Bool(f"tag.{c}?") if b.multi else b.present

    def tag_val(c):
        name = {v: k for k, v in CLAIM.items()}[c]
        b = e.by_name(name)
        if name == "clearanceRank":
            return z3.If(b.val == 2, z3.StringVal("confidential"), z3.If(b.val == 1, z3.StringVal("internal"),
                         z3.If(b.val == 0, z3.StringVal("public"), z3.StringVal("other"))))
        if name in ("piiAccess", "canWrite"):
            return z3.If(b.val, z3.StringVal("true"), z3.StringVal("false"))
        return b.val

    amt = e.by_name("amount")

    def z(a):
        k = a[0]
        if k == "lit":
            return z3.BoolVal(a[1])
        if k == "tag_has":
            return tag_has(a[1])
        if k == "tag_eq":
            return z3.And(tag_has(a[1]), tag_val(a[1]) == z3.StringVal(a[2]))  # getTag on missing = error -> false in a guarded permit
        if k == "tag_like_json_member":
            name = {v: kk for kk, v in CLAIM.items()}[a[1]]
            return z3.And(tag_has(a[1]), z3.Select(e.by_name(name).set, z3.StringVal(a[2])))
        if k == "in_has":
            return amt.present
        if k == "in_le":
            return z3.And(amt.present, trunc4(amt.val) <= z3.RealVal(str(a[2])))
        if k == "and":
            return z3.And(z(a[1]), z(a[2]))
        if k == "or":
            return z3.Or(z(a[1]), z(a[2]))
        if k == "not":
            return z3.Not(z(a[1]))
        raise ValueError(a)

    # claim absent => XACML multi-valued bag empty (for the like-encoded claims)
    links = []
    for c in ("domains", "regions"):
        name = {v: k for k, v in CLAIM.items()}[c]
        s = e.by_name(name).set
        x = z3.String(f"x.{c}")
        links.append(z3.Implies(z3.Not(tag_has(c)), z3.ForAll([x], z3.Not(z3.Select(s, x)))))
    # agent id claim (client_id) present for agent calls
    permits = [z3.And(tool == z3.StringVal(p["tool"]), z(p["ast"])) for p in policies if p["effect"] == "permit"]
    forbids = [z3.And(tool == z3.StringVal(p["tool"]), z(p["ast"])) for p in policies if p["effect"] == "forbid"]
    cedar_allow = z3.And(z3.Or(permits) if permits else z3.BoolVal(False), z3.Not(z3.Or(forbids)) if forbids else z3.BoolVal(True))
    if mode == "LOG_ONLY":
        cedar_allow = z3.BoolVal(True)  # engine attached in LOG_ONLY: every call succeeds
    s = z3.Solver()
    s.add(shape + links + [cedar_allow, z3.Not(xp)])
    r = s.check()
    out = {"query": "exists user, tool (open String), input: CedarAllow and not XACMLPermit", "result": str(r)}
    if r == z3.sat:
        m = s.model()
        cex = {"tool": m.eval(tool, model_completion=True).as_string()}
        for n in ("role", "employment", "clearanceRank", "agentId"):
            b = e.by_name(n)
            if z3.is_true(m.eval(b.present, model_completion=True)):
                v = m.eval(b.val, model_completion=True)
                cex[n] = v.as_string() if z3.is_string_value(v) else str(v)
        cex["domains∋sales"] = str(m.eval(z3.Select(e.by_name("domains").set, z3.StringVal("sales")), model_completion=True))
        if z3.is_true(m.eval(amt.present, model_completion=True)):
            v = m.eval(amt.val, model_completion=True)
            cex["amount"] = str(v.as_decimal(10)) if z3.is_rational_value(v) else str(v)
            cex["amount_after_truncation"] = str(m.eval(trunc4(amt.val), model_completion=True).as_decimal(6))
        out["counterexample"] = cex
        out["sound"] = False
    else:
        out["sound"] = r == z3.unsat
    # completeness (informational): XACML permit but Cedar denies
    s2 = z3.Solver()
    s2.add(shape + links + [xp, z3.Not(cedar_allow)])
    r2 = s2.check()
    out["completeness_gap_exists"] = str(r2)
    if r2 == z3.sat:
        m = s2.model()
        g = {"tool": m.eval(tool, model_completion=True).as_string()}
        if z3.is_true(m.eval(amt.present, model_completion=True)):
            g["amount"] = str(m.eval(amt.val, model_completion=True).as_decimal(10))
        for n in ("role", "employment", "clearanceRank", "agentId"):
            b = e.by_name(n)
            g[n] = (str(m.eval(b.val, model_completion=True)) if z3.is_true(m.eval(b.present, model_completion=True)) else "ABSENT")
        g["domains∋sales"] = str(m.eval(z3.Select(e.by_name("domains").set, z3.StringVal("sales")), model_completion=True))
        g["tag.domains?"] = str(m.eval(z3.Bool("tag.domains?"), model_completion=True))
        out["completeness_gap_example"] = g
    # completeness again under the schema assumption clearanceRank in {0,1,2}
    cr = e.by_name("clearanceRank")
    s3 = z3.Solver()
    s3.add(shape + links + [xp, z3.Not(cedar_allow), z3.Implies(cr.present, z3.And(cr.val >= 0, cr.val <= 2))])
    r3 = s3.check()
    out["completeness_gap_with_rank_domain"] = str(r3)
    if r3 == z3.sat:
        m = s3.model()
        g = {"tool": m.eval(tool, model_completion=True).as_string()}
        if z3.is_true(m.eval(amt.present, model_completion=True)):
            g["amount"] = str(m.eval(amt.val, model_completion=True).as_decimal(10))
        for n in ("role", "clearanceRank"):
            b = e.by_name(n)
            g[n] = (str(m.eval(b.val, model_completion=True)) if z3.is_true(m.eval(b.present, model_completion=True)) else "ABSENT")
        out["completeness_gap_with_rank_domain_example"] = g
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("policy_dir", nargs="?", default=os.path.join(SPIKE, "xacml"))
    ap.add_argument("--out", default=os.path.join(HERE, "out", "agentcore"))
    a = ap.parse_args()
    summary = {}
    for variant in ("exact", "sound"):
        od = os.path.join(a.out, variant)
        os.makedirs(od, exist_ok=True)
        plan, pols = translate(a.policy_dir, variant == "sound")
        text = "\n\n".join(p["cedar"] for p in pols) + "\n"
        open(os.path.join(od, "policies.cedar"), "w").write(text)
        json.dump(plan, open(os.path.join(od, "plan.json"), "w"), indent=2)
        rows = cedar_cases(text, od)
        snd = soundness(a.policy_dir, pols)
        y3 = soundness(a.policy_dir, pols, mode="LOG_ONLY")
        summary[variant] = {"cedar_cli_cases": rows, "cases_pass": sum(r["pass"] for r in rows), "I6": snd, "Y3_LOG_ONLY": y3,
                            "untranslatable": plan["untranslatable"]}
        print(variant, "cedar CLI:", f"{summary[variant]['cases_pass']}/{len(rows)}",
              [r["id"] for r in rows if not r["pass"]], "| I6 sound:", snd["sound"], snd.get("counterexample"),
              "| gap:", snd["completeness_gap_exists"], snd.get("completeness_gap_example"), "| Y3:", y3.get("counterexample"))
    json.dump(summary, open(os.path.join(a.out, "results.json"), "w"), indent=2, default=str)


if __name__ == "__main__":
    main()

"""Prototype: Rego agent plane -> Amazon Bedrock AgentCore Policy (Cedar).

Translation (per known tool x catalog role): partially evaluate
`data.authz.agent.allow` with `input.args` unknown. The residual is either
false (no permit), true, or a conjunction over tool arguments that maps to
Cedar `context.input` conditions. Roles with the same residual are grouped
into one `permit`. A3 (destructive annotation, a deny) becomes `forbid` for
each registered tool whose annotations trigger the source deny.

Checks:
  * `cedar validate` against an AgentCore-like schema;
  * `cedar authorize` on all 12 agent cases (T-0xx);
  * I6 soundness/completeness with Z3: Cedar decision (from the same IR the
    printer uses) vs. the Rego encoding, exhaustive over roles and tools,
    proof over all amounts, under two platform models for JSON numbers.
Writes out/agentcore/*.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import z3

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(ROOT / "smt"))
import harness  # noqa: E402
import spike  # noqa: E402
from rego2smt import NUM, STR, Context  # noqa: E402

CEDAR = ROOT / ".tools" / "cedar" / "bin" / "cedar"
GATEWAY = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw"
ISSUER = "https://idp.example.com"
OUT = spike.OUT / "agentcore"


def action_id(tool: str) -> str:
    server, name = tool.split(".", 1)
    return f"{server}___{name}"


def translate_residual(queries) -> tuple[list | None, list[str]]:
    """Residual -> list of conditions (None = never allowed)."""
    if not queries:
        return None, []
    if len(queries) > 1:
        return None, ["disjunctive residual (not needed by the scenario)"]
    conds, bad = [], []
    for e in queries[0]:
        t = e["terms"]
        op = ".".join(str(x["value"]) for x in t[0]["value"])
        args = t[1:]
        if op == "is_number" and args[0]["type"] == "ref":
            conds.append(("has_number", args[0]["value"][-1]["value"]))
        elif op == "lte" and args[0]["type"] == "ref" and args[1]["type"] == "number":
            conds.append(("le", args[0]["value"][-1]["value"], args[1]["value"]))
        else:
            bad.append(json.dumps(t)[:160])
    return conds, bad


def build(opa) -> dict:
    cat = spike.CATALOG
    ir = {"permits": [], "forbids": [], "untranslatable": [], "assumptions": [
        "Gateway authorizer is CUSTOM_JWT; the end user's scenario role arrives as JWT claim `role` (string tag) from a trusted IdP whose `iss` is pinned",
        "Role -> attributes mapping is the catalog snapshot; user attribute conditions (A0/A1 via P1/P6) are compiled to role sets by exhaustive evaluation",
        "The gateway validates tool input against the tool's JSON schema (amount is a JSON number); is_number(amount) becomes `context.input has amount`",
        "JSON number -> Cedar decimal: model M1 exact (inputs with >4 decimals rejected), model M2 truncated to 4 decimals (AgentCore docs say 'truncated'; UNVERIFIED which applies)",
        "Policy engine attached in ENFORCE mode and every policy ACTIVE (else Y3: LOG_ONLY lets every call through)",
    ]}
    for tool, meta in cat["tools"].items():
        groups: dict[str, dict] = {}
        for role, attrs in cat["principals"].items():
            inp = {"agent": {"id": spike.AGENT_ID}, "user": attrs, "tool": meta}
            res = opa._post("/v1/compile", {"query": "data.authz.agent.allow == true", "input": inp, "unknowns": ["input.args"]})
            conds, bad = translate_residual(res.get("result", {}).get("queries", []))
            for b in bad:
                ir["untranslatable"].append({"tool": tool, "role": role, "literal": b})
            if conds is None:
                continue
            g = groups.setdefault(json.dumps(conds), {"tool": tool, "conds": conds, "roles": []})
            g["roles"].append(role)
        for g in groups.values():
            g["source"] = ["A1", "A0", "P1", "P6"] if tool == "crm.lookup_customer" else ["A2"]
            ir["permits"].append(g)
        deny = opa.data("authz/agent/deny", {"agent": {"id": spike.AGENT_ID}, "tool": meta})
        if deny is True:
            ir["forbids"].append({"tool": tool, "source": ["A3"]})
    ir["untranslatable"].append({"rule": "A3", "what": "destructive_hint over the OPEN set of tools",
                                 "why": "AgentCore Cedar cannot read tool annotations; compiled to forbids over registered tools. Tools added later are covered by A4 (default deny), which holds because every source permit pins the tool name (proved: I4)"})
    return ir


def cedar_text(ir: dict) -> str:
    out = []
    for i, p in enumerate(ir["permits"]):
        roles = ", ".join(f'"{r}"' for r in sorted(p["roles"]))
        conds = [f'principal.hasTag("iss") && principal.getTag("iss") == "{ISSUER}"',
                 f'principal.hasTag("role") && [{roles}].contains(principal.getTag("role"))']
        for c in p["conds"]:
            if c[0] == "has_number":
                conds.append(f"context.input has {c[1]}")
            elif c[0] == "le":
                conds.append(f'context.input.{c[1]}.lessThanOrEqual(decimal("{float(c[2]):.4f}"))')
        out.append(f'// source: {", ".join(p["source"])} (policy/agent_plane.rego)\n'
                   f'@id("permit-{i}-{action_id(p["tool"])}")\n'
                   f'permit (\n  principal is AgentCore::OAuthUser,\n  action == AgentCore::Action::"{action_id(p["tool"])}",\n'
                   f'  resource == AgentCore::Gateway::"{GATEWAY}"\n) when {{\n  ' + " &&\n  ".join(conds) + "\n};\n")
    for f in ir["forbids"]:
        out.append(f'// source: {", ".join(f["source"])} (destructive_hint = true at build time)\n'
                   f'@id("forbid-{action_id(f["tool"])}")\n'
                   f'forbid (\n  principal,\n  action == AgentCore::Action::"{action_id(f["tool"])}",\n'
                   f'  resource == AgentCore::Gateway::"{GATEWAY}"\n);\n')
    return "\n".join(out)


SCHEMA = """// Approximation of the schema AgentCore derives from the gateway's tools
namespace AgentCore {
  entity OAuthUser tags String;
  entity Gateway;
  action "crm___lookup_customer" appliesTo { principal: [OAuthUser], resource: [Gateway],
    context: { input: { customer_id: String } } };
  action "crm___issue_refund" appliesTo { principal: [OAuthUser], resource: [Gateway],
    context: { input: { order_id: String, amount?: __cedar::decimal } } };
  action "crm___delete_customer" appliesTo { principal: [OAuthUser], resource: [Gateway],
    context: { input: { customer_id: String } } };
  action "crm___export_all_customers" appliesTo { principal: [OAuthUser], resource: [Gateway],
    context: { input: {} } };
}
"""


def run_cedar_cases(policies: Path, schema: Path) -> list[dict]:
    exp = spike.expected_cases()["agent_plane"]
    out = []
    for c in exp:
        uid = f"user-{c['on_behalf_of']}"
        entities = [{"uid": {"type": "AgentCore::OAuthUser", "id": uid}, "attrs": {}, "parents": [],
                     "tags": {"role": c["on_behalf_of"], "iss": ISSUER}},
                    {"uid": {"type": "AgentCore::Gateway", "id": GATEWAY}, "attrs": {}, "parents": []}]
        inp = {}
        for k, v in c.get("input", {}).items():
            inp[k] = {"__extn": {"fn": "decimal", "arg": f"{float(v):.4f}"}} if k == "amount" else v
        req = {"principal": f'AgentCore::OAuthUser::"{uid}"',
               "action": f'AgentCore::Action::"{action_id(c["tool"])}"',
               "resource": f'AgentCore::Gateway::"{GATEWAY}"', "context": {"input": inp}}
        rf, ef = OUT / "req.json", OUT / "entities.json"
        rf.write_text(json.dumps(req))
        ef.write_text(json.dumps(entities))
        r = subprocess.run([str(CEDAR), "authorize", "--policies", str(policies), "--schema", str(schema),
                            "--request-json", str(rf), "--entities", str(ef)], capture_output=True, text=True)
        first = r.stdout.strip().splitlines()[0] if r.stdout.strip() else ""
        got = "allow" if first.startswith("ALLOW") else "deny" if first.startswith("DENY") else "error"
        out.append({"id": c["id"], "expected": c["decision"], "cedar": got, "pass": got == c["decision"],
                    "note": " | ".join((r.stdout + r.stderr).strip().splitlines()[:3])})
    rf.unlink(missing_ok=True)
    ef.unlink(missing_ok=True)
    return out


# ------------------------------------------------------------- I6 soundness
def trunc4(x):
    pos = z3.ToReal(z3.ToInt(x * 10000)) / 10000
    neg = -z3.ToReal(z3.ToInt(-x * 10000)) / 10000
    return z3.If(x >= 0, pos, neg)


def soundness(ir: dict) -> list[dict]:
    prog = harness.program()
    cat = spike.CATALOG
    results = []
    tools = list(cat["tools"]) + ["<unknown tool>"]
    for model in ("M1-exact", "M2-truncate-4dp"):
        unsound, incomplete = [], []
        for role, attrs in list(cat["principals"].items()) + [("<role without claim>", None)]:
            for tool in tools:
                ctx = Context(prog, mode="schema", schema=harness.SCHEMAS["authz.agent"])
                allow = ctx.rule_value("authz.agent", "allow").ok()
                pins = [ctx.input.child("agent").child("id").dv,
                        ctx.input.child("agent").child("id").sv == z3.StringVal(spike.AGENT_ID),
                        ctx.input.child("agent").child("id").tyv == STR]
                if attrs is not None:
                    pins += harness.pin(ctx, "input.user", attrs)
                else:
                    pins.append(z3.Not(ctx.input.child("user").dv))
                tnode = ctx.input.child("tool")
                if tool in cat["tools"]:
                    pins += harness.pin(ctx, "input.tool", cat["tools"][tool])
                else:
                    known = z3.Or(*[tnode.child("name").sv == z3.StringVal(t) for t in cat["tools"]])
                    pins += [tnode.child("name").dv, tnode.child("name").tyv == STR, z3.Not(known)]
                amt = ctx.input.child("args").child("amount")
                x = amt.nv
                has = z3.And(amt.dv, amt.tyv == NUM)
                xc = x if model == "M1-exact" else trunc4(x)
                cedar_terms = []
                for p in ir["permits"]:
                    if tool != p["tool"] or attrs is None or role not in p["roles"]:
                        continue
                    cs = []
                    for c in p["conds"]:
                        if c[0] == "has_number":
                            cs.append(has)
                        elif c[0] == "le":
                            cs.append(xc <= z3.RealVal(str(c[2])))
                    cedar_terms.append(z3.And(*cs))
                forbidden = any(f["tool"] == tool for f in ir["forbids"])
                cedar = z3.And(z3.Or(*cedar_terms) if cedar_terms else z3.BoolVal(False), z3.BoolVal(not forbidden))
                if model == "M1-exact":  # inputs with more than 4 decimals are rejected by the platform
                    pins.append(z3.Implies(has, x * 10000 == z3.ToReal(z3.ToInt(x * 10000))))
                for label, bad, sink in (("unsound", z3.And(cedar, z3.Not(allow)), unsound),
                                         ("incomplete", z3.And(allow, z3.Not(cedar)), incomplete)):
                    s = z3.Solver()
                    s.add(*ctx.constraints, *pins, bad)
                    r = s.check()
                    if r == z3.sat:
                        m = s.model()
                        a = m.eval(x, model_completion=True)
                        sink.append({"role": role, "tool": tool,
                                     "amount": float(a.numerator_as_long()) / a.denominator_as_long() if z3.is_true(m.eval(has, model_completion=True)) else "absent"})
                    elif r != z3.unsat:
                        sink.append({"role": role, "tool": tool, "result": str(r)})
        results.append({"platform_model": model, "assurance": "proof over all amounts; exhaustive over roles (catalog + no claim) and tools (registered + one symbolic unknown)",
                        "sound": not unsound, "unsound_examples": unsound[:5], "complete": not incomplete, "incomplete_examples": incomplete[:5]})
    return results


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    with spike.opa_server() as opa:
        ir = build(opa)
    pol, sch = OUT / "policies.cedar", OUT / "agentcore.cedarschema"
    pol.write_text(cedar_text(ir))
    sch.write_text(SCHEMA)
    (OUT / "ir.json").write_text(json.dumps(ir, indent=1))
    v = subprocess.run([str(CEDAR), "validate", "--schema", str(sch), "--policies", str(pol)], capture_output=True, text=True)
    cases = run_cedar_cases(pol, sch)
    snd = soundness(ir)
    rep = {"validate": {"exit": v.returncode, "output": (v.stdout + v.stderr).strip()}, "cases": cases, "i6": snd}
    (OUT / "report.json").write_text(json.dumps(rep, indent=1))
    print("cedar validate:", v.returncode, (v.stdout + v.stderr).strip()[:300])
    print(f"cedar authorize on agent cases: {sum(c['pass'] for c in cases)}/{len(cases)}")
    for c in cases:
        if not c["pass"]:
            print("  FAIL", c)
    for r in snd:
        print(f"I6 {r['platform_model']}: sound={r['sound']} {r['unsound_examples'][:2]} complete={r['complete']} {r['incomplete_examples'][:2]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Prototype: Cerbos `mcp_tool` policy -> Google Cloud IAM Unified Access
Policy (UAP) JSON for Agent Gateway egress, with a per-rule untranslatable
report and an I6 check.

Because Cerbos conditions are CEL and UAP conditions are CEL, the translator
works by ATTRIBUTE RENAMING over the parsed CEL AST, then checks the result
against the UAP CEL subset (==, !=, in, &&, ||, !; no numeric comparison):
  R.id == "crm.t"                 -> destination.agent_registry.mcp_server.name == "crm"
                                     && destination.agent_registry.mcp_server.tool.name == "t"
  R.attr.server                   -> destination.agent_registry.mcp_server.name
  R.attr.annotations.X            -> destination.agent_registry.mcp_server.tool.annotations.X
  R.attr.agent == "a"             -> UAP `principals` (agent identity), not a condition
  P.* (end user), roles, R.attr.input.* (tool arguments), C.* lookups on P
                                  -> UNTRANSLATABLE at the gateway (7c, 8c.16)
ALLOW rules with any untranslatable conjunct are omitted (fail closed).
DENY rules with untranslatable conjuncts could be emitted WIDER (dropping a
conjunct of a deny only adds denials) - reported, not needed here.
"""
import json
import os
import sys

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
SPIKE = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SPIKE, "scripts"), os.path.join(SPIKE, "verify")]
from cerbos_z3 import Model, PolicySet, cel_src, parse_cel  # noqa: E402
from scenario_model import AGENT, POLICIES, TOOLS, load_cases  # noqa: E402

PROJECT = "projects/123456789"
AGENT_PRINCIPAL = "principal://agents.global.org-1111.system.id.goog/resources/aiplatform/projects/123456789/locations/us-central1/reasoningEngines/{}"
PERM = "iap.googleapis.com/resources.egressViaIAP"
D = "destination.agent_registry.mcp_server"


class Untranslatable(Exception):
    pass


def path(e):
    f = []
    while e[0] == "sel":
        f.append(e[2])
        e = e[1]
    return (e[1] if e[0] == "id" else None), list(reversed(f))


def lit(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, str):
        return json.dumps(v)
    raise Untranslatable(f"literal {v!r} (UAP CEL has no numbers)")


class Rename:
    """CEL AST -> UAP CEL text, collecting untranslatable references and
    the agent principal pin."""

    def __init__(self, vdefs):
        self.vdefs, self.agents, self.problems = vdefs, [], []

    def go(self, e):
        op = e[0]
        if op == "lit":
            return lit(e[1])
        if op in ("and", "or"):
            a, b = self.go(e[1]), self.go(e[2])
            if op == "and":
                if a == "true":
                    return b
                if b == "true":
                    return a
            return f"({a} {'&&' if op == 'and' else '||'} {b})"
        if op == "not":
            return f"!{self.go(e[1])}"
        if op == "sel" and path(e)[0] == "variables":
            return self.go(parse_cel(cel_src(self.vdefs[path(e)[1][0]])))
        if op in ("==", "!="):
            a, b = e[1], e[2]
            if a[0] == "lit":
                a, b = b, a
            root, f = path(a)
            if b[0] != "lit":
                self.problems.append("comparison between two non-literal terms")
                return "true"
            if root == "resource" and f == ["id"]:
                srv, tool = b[1].split(".", 1)
                x = f'({D}.name == "{srv}" && {D}.tool.name == "{tool}")'
                return x if op == "==" else f"!{x}"
            if root == "resource" and f == ["attr", "server"]:
                return f"{D}.name {op} {lit(b[1])}"
            if root == "resource" and f[:2] == ["attr", "annotations"] and len(f) == 3:
                return f"{D}.tool.annotations.{f[2]} {op} {lit(b[1])}"
            if root == "resource" and f == ["attr", "agent"] and op == "==":
                self.agents.append(b[1])
                return "true"
            return self._bad(root, f)
        if op == "in":
            return self._bad(*path(e[2])) if path(e[2])[0] else self._bad("expr", ["in"])
        if op in ("<", "<=", ">", ">="):
            return self._bad(*path(e[1])) if e[1][0] == "sel" else self._bad("expr", [op])
        if op == "has":
            return self._bad(*path(e[1]))
        if op == "sel":
            return self._bad(*path(e))
        if op == "idx":
            return self._bad("C-map-lookup", [])
        raise Untranslatable(op)

    def _bad(self, root, f):
        ref = f"{root}.{'.'.join(f)}" if f else root
        if root == "principal":
            why = "end-user attribute: Agent Gateway egress IAM evaluates only the agent identity"
        elif root == "resource" and f[:2] == ["attr", "input"]:
            why = "tool-argument value: UAP CEL has no argument attributes"
        else:
            why = "construct outside the UAP CEL subset (numeric comparison / map lookup / variable)"
        self.problems.append(f"{ref}: {why}")
        return "true"


def translate(policy_dir=POLICIES):
    ps = PolicySet(policy_dir)
    pol = ps.resource["mcp_tool"]
    vdefs = dict((pol.get("variables") or {}).get("local", {}))
    rules, report = [], []
    for r in pol["rules"]:
        rn = Rename(vdefs)
        expr = rn.go(parse_cel(cel_src(r["condition"]["match"]["expr"]))) if r.get("condition") else "true"
        if "*" not in r.get("roles", ["*"]):
            rn.problems.append(f"roles {r['roles']}: end-user roles are not visible at the gateway")
        if r["effect"] == "EFFECT_ALLOW" and rn.problems:
            report.append({"rule": r["name"], "effect": "ALLOW", "status": "untranslatable", "reasons": rn.problems,
                           "consequence": "not emitted; calls it would allow are denied on Google (fail closed)",
                           "compensating_options": "intent open question #8 (b) per-role-class agent identities for end-user conditions; "
                                                   "argument bounds have no gateway-side option except (c) a CONTENT_AUTHZ extension"})
            continue
        if r["effect"] == "EFFECT_DENY" and rn.problems:
            report.append({"rule": r["name"], "effect": "DENY", "status": "widened", "reasons": rn.problems})
        agents = rn.agents or [AGENT]
        rules.append({"description": f"{r['name']} (source policies/mcp_tool.yaml)"[:256],
                      "effect": "ALLOW" if r["effect"] == "EFFECT_ALLOW" else "DENY",
                      "principals": [AGENT_PRINCIPAL.format(a) for a in agents] if rn.agents else
                                    [f"principalSet://agents.global.org-1111.system.id.goog/attribute.container/{PROJECT}"],
                      "operation": {"permissions": [PERM]},
                      "conditions": {"iap.googleapis.com": {"expression": expr}}})
        report.append({"rule": r["name"], "effect": r["effect"], "status": "translated" + (" (widened)" if rn.problems else ""),
                       "cel_transfer": "direct (attribute renaming only)"})
    report.append({"rule": "A0 delegation ceiling", "status": "untranslatable",
                   "reasons": ["egress IAM cannot see the end user; delegated-user limits only downstream via 3LO scopes"]})
    report.append({"rule": "A4 default deny", "status": "native", "reasons": ["Agent Gateway egress is default-deny when no ALLOW matches"]})
    policy = {"name": f"{PROJECT}/locations/global/accessPolicies/crm-agent-egress",
              "displayName": "crm agent egress (generated)",
              "details": {"rules": rules}}
    binding = {"name": f"{PROJECT}/locations/global/policyBindings/crm-agent-egress",
               "target": {"resource": f"//networkservices.googleapis.com/{PROJECT}/locations/us-central1/agentGateways/{AGENT}-gw"},
               "policyKind": "ACCESS", "policy": policy["name"],
               "annotations": {"rollout": "ENFORCED (generator never emits iamEnforcementMode: DRY_RUN for a required rule)"}}
    return policy, binding, report


def uap_allows(policy, tool, agent_principal, binding):
    """Concrete UAP semantics (7c): DRY_RUN -> nothing enforced; any DENY wins;
    then any ALLOW; else deny. Conditions are evaluated with a tiny evaluator
    over the renamed attributes (the expressions are in the UAP subset)."""
    if binding.get("iamEnforcementMode") == "DRY_RUN":
        return True
    srv, t = tool.split(".", 1)
    env = {f"{D}.name": srv, f"{D}.tool.name": t}
    for k, v in TOOLS.get(tool, {"read_only_hint": False, "destructive_hint": False}).items():
        env[f"{D}.tool.annotations.{k}"] = v

    def ev(expr):
        e = expr
        for k, v in sorted(env.items(), key=lambda kv: -len(kv[0])):
            e = e.replace(k, json.dumps(v) if isinstance(v, str) else ("True" if v else "False"))
        e = e.replace("&&", " and ").replace("||", " or ").replace("!=", "<>").replace("!", " not ").replace("<>", "!=")
        e = e.replace("true", "True").replace("false", "False")
        return eval(e, {"__builtins__": {}})

    def match(r):
        ok_p = any(p == agent_principal or p.startswith("principalSet://") for p in r["principals"])
        return ok_p and ev(r["conditions"]["iap.googleapis.com"]["expression"])
    rules = policy["details"]["rules"]
    if any(r["effect"] == "DENY" and match(r) for r in rules):
        return False
    return any(r["effect"] == "ALLOW" and match(r) for r in rules)


def check_i6(policy, binding):
    """Soundness over the agent-plane request space that Google can observe:
    for every tool (known + an unknown later tool) the UAP may allow only if
    the source allows it for EVERY end user/input (the gateway cannot tell
    users or inputs apart) - proved per tool with the Z3 model."""
    m = Model(POLICIES)
    res, cex = [], []
    for tool in list(TOOLS) + ["crm.tool_added_later"]:
        g = uap_allows(policy, tool, AGENT_PRINCIPAL.format(AGENT), binding)
        if not g:
            res.append({"tool": tool, "uap": "deny"})
            continue
        req = m.request("mcp_tool", "g", action="invoke")
        s = z3.Solver()
        s.add(*req.constraints(), req.R.id == z3.StringVal(tool), req.R.attr(["agent"]).v == z3.StringVal(AGENT),
              z3.Not(m.decide(req)))
        r = s.check()
        res.append({"tool": tool, "uap": "allow", "source_denies_some_user": str(r) == "sat"})
        if str(r) == "sat":
            cex.append(tool)
    return {"per_tool": res, "sound": not cex, "unsound_tools": cex}


def main():
    policy, binding, report = translate()
    out = {"policy": policy, "binding": binding}
    json.dump(out, open(os.path.join(HERE, "google_uap.json"), "w"), indent=1)
    json.dump(report, open(os.path.join(HERE, "google_untranslatable.json"), "w"), indent=1)
    i6 = {"generated": check_i6(policy, binding)}
    # Y4: allow on MCP server crm with no tool.name condition
    y4 = json.loads(json.dumps(policy))
    y4["details"]["rules"].append({"description": "Y4 injected", "effect": "ALLOW", "principals": [AGENT_PRINCIPAL.format(AGENT)],
                                   "operation": {"permissions": [PERM]}, "conditions": {"iap.googleapis.com": {"expression": f'{D}.name == "crm"'}}})
    i6["Y4_allow_without_tool_name"] = check_i6(y4, binding)
    # Y5: binding left at DRY_RUN
    i6["Y5_dry_run"] = check_i6(policy, dict(binding, iamEnforcementMode="DRY_RUN"))
    # agent cases on Google (decision depends only on tool)
    _, ap = load_cases()
    cases = []
    for c in ap:
        g = uap_allows(policy, c["tool"], AGENT_PRINCIPAL.format(AGENT), binding)
        cases.append({"id": c["id"], "expected": c["decision"], "google": "allow" if g else "deny",
                      "match": ("allow" if g else "deny") == c["decision"]})
    i6["agent_cases"] = {"match": sum(c["match"] for c in cases), "total": len(cases),
                         "mismatches_due_to_untranslatable": [c["id"] for c in cases if not c["match"]]}
    json.dump(i6, open(os.path.join(SPIKE, "out", "google_i6.json"), "w"), indent=1)
    print(json.dumps(policy["details"]["rules"], indent=1))
    print(json.dumps(report, indent=1))
    print(json.dumps(i6, indent=1))


if __name__ == "__main__":
    main()

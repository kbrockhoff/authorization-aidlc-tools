"""Google Agent Gateway prototype: XACML agent-plane rules -> IAM UAP (CEL) + binding,
plus a per-rule untranslatable report, and a Z3 soundness proof (UAP allow ⊆ XACML Permit).

Classification of each agent-plane rule by the attribute categories it reads:
  * reads access-subject (end user) or tool-input (arguments)  -> not visible to UAP CEL
      - Permit rule: UNTRANSLATABLE (dropping the condition would widen access; never emitted)
      - Deny rule:   emitted with the user/argument condition dropped (over-deny, sound) and reported
  * reads only resource/tool attributes (+ agent identity)       -> translated to CEL
Root combining (deny-unless-permit over deny-overrides) = UAP "any DENY blocks, else any ALLOW, else default deny".
"""
import argparse
import json
import os
import sys

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
SPIKE = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SPIKE, "scripts"))
sys.path.insert(0, os.path.join(SPIKE, "smt"))
import cases as C  # noqa: E402
import scenario as S  # noqa: E402
import xacml_smt as X  # noqa: E402

NS = X.NS
AGENT_PRINCIPAL = "principal://agents.global.org-123456789012.system.id.goog/resources/aiplatform/projects/42/locations/us-central1/reasoningEngines/sales-assistant"
GATEWAY = "//networkservices.googleapis.com/projects/demo-proj/locations/us-central1/agentGateways/egress-gw"
PERM = "iap.googleapis.com/resources.egressViaIAP"
CEL_ATTR = {"toolName": "destination.agent_registry.mcp_server.tool.name",
            "destructiveHint": "destination.agent_registry.mcp_server.tool.annotations.destructive_hint"}


def categories(rule):
    cats = set()
    for d in rule.iter(NS + "AttributeDesignator"):
        cats.add(S.BY_KEY[(d.get("Category"), d.get("AttributeId"))])
    return cats


def cel_for(rule):
    """Translate the resource-only part of a rule into CEL (fragment: equality / is-in on tool name + annotations)."""
    parts = []
    for m in rule.find(NS + "Target").iter(NS + "Match"):
        name = S.BY_KEY[(m.find(NS + "AttributeDesignator").get("Category"), m.find(NS + "AttributeDesignator").get("AttributeId"))]
        if name == "toolName":
            mcp, tool = m.find(NS + "AttributeValue").text.split(".", 1)
            parts.append(f'destination.agent_registry.mcp_server.name == "{mcp}" && {CEL_ATTR["toolName"]} == "{tool}"')
    c = rule.find(NS + "Condition")
    if c is not None:
        a = list(c)[0]
        if a.get("FunctionId", "").endswith("boolean-is-in"):
            v = a.find(NS + "AttributeValue").text
            d = a.find(NS + "AttributeDesignator")
            name = S.BY_KEY[(d.get("Category"), d.get("AttributeId"))]
            parts.append(f'destination.agent_registry.mcp_server.name == "crm" && {CEL_ATTR[name]} == {v}')
    return " && ".join(f"({p})" for p in parts) or "true"


def translate(policy_dir):
    enc = X.Encoder(policy_dir)
    ap = enc.elems["urn:example:scn:policy:agent-plane"]
    rules, untrans, ir = [], [], []
    user_attrs = {"role", "domains", "clearanceRank", "regions", "piiAccess", "employment", "canWrite"}
    for rule in ap.findall(NS + "Rule"):
        rid = rule.get("RuleId").rsplit("/", 1)[-1]
        eff = rule.get("Effect")
        cats = categories(rule)
        needs_user = sorted(cats & user_attrs)
        needs_args = sorted(cats & {"amount"})
        if eff == "Permit" and (needs_user or needs_args):
            why = []
            if needs_user:
                why.append(f"conditions on the end user ({', '.join(needs_user)}); Google egress IAM evaluates the agent identity only")
            if needs_args:
                why.append(f"conditions on tool-argument values ({', '.join(needs_args)}); UAP CEL has no argument attributes")
            untrans.append({"rule": rid, "effect": "permit", "status": "UNTRANSLATABLE", "reasons": why,
                            "consequence": "no ALLOW emitted: the tool is denied for everyone on Google (completeness gap, fail-closed)",
                            "scenario_rules": {"A1": ["A0", "A1"], "A2sales": ["A0", "A2"], "A2finance": ["A0", "A2"]}.get(rid, [rid])})
            continue
        cel = cel_for(rule)
        entry = {"description": f"{rid} (alfa/policy.alfa#{rid})", "effect": "ALLOW" if eff == "Permit" else "DENY",
                 "principals": ["principalSet://agents.global.org-123456789012.system.id.goog/*"] if eff == "Deny" else [AGENT_PRINCIPAL],
                 "operation": {"permissions": [PERM]}, "conditions": {"iap.googleapis.com": {"expression": cel}}}
        rules.append(entry)
        ir.append({"effect": entry["effect"], "source_rule": rid, "cel_ir": cel_ir(rule)})
        if eff == "Deny" and (needs_user or needs_args):
            untrans.append({"rule": rid, "effect": "deny", "status": "OVER-APPROXIMATED", "reasons": ["user/argument condition dropped; denies more"]})
        if "destructiveHint" in cats:
            untrans.append({"rule": rid, "effect": "deny", "status": "FLAG 8c.5",
                            "reasons": ["relies on destructive_hint declared by the MCP server itself; a misdeclared tool escapes A3. "
                                        "A tool-name DENY for known destructive tools is added as defence in depth"]})
            known = [t.split(".", 1)[1] for t, a in S.TOOLS.items() if a["destructive_hint"]]
            rules.append({"description": f"{rid} defence in depth: known destructive tools by name", "effect": "DENY",
                          "principals": ["principalSet://agents.global.org-123456789012.system.id.goog/*"],
                          "operation": {"permissions": [PERM]},
                          "conditions": {"iap.googleapis.com": {"expression":
                              'destination.agent_registry.mcp_server.name == "crm" && ' + CEL_ATTR["toolName"] + " in [" + ", ".join(f'"{t}"' for t in known) + "]"}}})
            ir.append({"effect": "DENY", "source_rule": rid, "cel_ir": ("tool_in", known)})
    untrans.append({"rule": "A0", "effect": "-", "status": "UNTRANSLATABLE",
                    "reasons": ["delegation ceiling needs the end user's identity at egress; Google has none (intent open question #8)"]})
    uap = {"name": "organizations/123456789012/locations/global/accessPolicies/crm-agent-egress",
           "displayName": "crm agent egress (generated)",
           "details": {"rules": rules}}
    binding = {"name": "projects/demo-proj/locations/global/policyBindings/crm-agent-egress",
               "target": {"resource": GATEWAY}, "policyKind": "ACCESS", "policy": uap["name"]}
    gateway_meta = {"metadata": {"iapPolicyVersion": "V2"}, "note": "iamEnforcementMode key absent => ENFORCED (DRY_RUN is target defect Y5)"}
    return {"target": "gcp-agent-gateway", "uap": uap, "policy_binding": binding, "gateway": gateway_meta,
            "untranslatable": untrans, "ir": ir,
            "assumptions": ["Egress default deny; any matching DENY blocks; else any ALLOW (UAP or roles/iap.egressor) permits",
                            "No classic allow policy grants roles/iap.egressor to the agent (checked as drift, 8c.10)",
                            "MCP server crm registered in Agent Registry as name 'crm'; tool names are bare names",
                            "End user's role is NOT visible at egress (no assumption that it is)"]}


def cel_ir(rule):
    cats = categories(rule)
    if "destructiveHint" in cats:
        return ("destructive",)
    tools = [m.find(NS + "AttributeValue").text.split(".", 1)[1] for m in rule.find(NS + "Target").iter(NS + "Match")
             if S.BY_KEY[(m.find(NS + "AttributeDesignator").get("Category"), m.find(NS + "AttributeDesignator").get("AttributeId"))] == "toolName"]
    return ("tool_in", tools)


def soundness(policy_dir, plan, extra_allow=None, dry_run=False):
    enc = X.Encoder(policy_dir)
    e = X.Env("r")
    tool = z3.String("tool")  # bare tool name on server crm, open set
    dest = z3.Bool("annot.destructive")
    shape = [e.by_name("actionId").present, e.by_name("actionId").val == z3.StringVal("invoke"),
             e.by_name("resourceType").present, e.by_name("resourceType").val == z3.StringVal("tool"),
             e.by_name("toolName").present, e.by_name("toolName").val == z3.Concat(z3.StringVal("crm."), tool),
             e.by_name("agentId").present, e.by_name("agentId").val == z3.StringVal(S.AGENT)]
    dh = e.by_name("destructiveHint")
    shape += [dh.present, dh.val == dest]  # UAP reads the same annotation the PIP supplies
    for t, a in S.TOOLS.items():
        shape.append(z3.Implies(tool == z3.StringVal(t.split(".", 1)[1]), dest == z3.BoolVal(a["destructive_hint"])))
    xp = enc.decision(X.ROOT, e).P

    def z(ir):
        if ir[0] == "destructive":
            return dest
        if ir[0] == "tool_in":
            return z3.Or([tool == z3.StringVal(t) for t in ir[1]]) if ir[1] else z3.BoolVal(False)
        if ir[0] == "any":
            return z3.BoolVal(True)
        raise ValueError(ir)

    irs = list(plan["ir"]) + ([extra_allow] if extra_allow else [])
    deny = z3.Or([z(r["cel_ir"]) for r in irs if r["effect"] == "DENY"] or [z3.BoolVal(False)])
    allow = z3.Or([z(r["cel_ir"]) for r in irs if r["effect"] == "ALLOW"] or [z3.BoolVal(False)])
    g_allow = z3.BoolVal(True) if dry_run else z3.And(z3.Not(deny), allow)
    s = z3.Solver()
    s.add(shape + [g_allow, z3.Not(xp)])
    r = s.check()
    out = {"query": "exists end user (any attributes), tool (open), input: GoogleAllow and not XACMLPermit", "result": str(r), "sound": r == z3.unsat}
    if r == z3.sat:
        m = s.model()
        cex = {"tool": "crm." + m.eval(tool, model_completion=True).as_string(),
               "destructive_hint": str(m.eval(dest, model_completion=True))}
        for n in ("role", "employment"):
            b = e.by_name(n)
            cex[n] = m.eval(b.val, model_completion=True).as_string() if z3.is_true(m.eval(b.present, model_completion=True)) else "ABSENT"
        out["counterexample"] = cex
    return out


def case_table(plan):
    exp = C.load_expected()
    rows = []
    gap_tools = {"A1": "crm.lookup_customer", "A2sales": "crm.issue_refund", "A2finance": "crm.issue_refund"}
    untrans_tools = {gap_tools[u["rule"]] for u in plan["untranslatable"] if u.get("status") == "UNTRANSLATABLE" and u["rule"] in gap_tools}
    for c in exp["agent_plane"]:
        tool = c["tool"]
        dest = S.TOOLS.get(tool, {}).get("destructive_hint", False)
        bare = tool.split(".", 1)[1]
        denied = any((r["cel_ir"][0] == "destructive" and dest) or (r["cel_ir"][0] == "tool_in" and bare in r["cel_ir"][1])
                     for r in plan["ir"] if r["effect"] == "DENY")
        allowed = (not denied) and any(r["cel_ir"][0] == "tool_in" and bare in r["cel_ir"][1] for r in plan["ir"] if r["effect"] == "ALLOW")
        g = "allow" if allowed else "deny"
        status = "match" if g == c["decision"] else ("reported-untranslatable" if tool in untrans_tools else "MISMATCH")
        rows.append({"id": c["id"], "expected": c["decision"], "google": g, "status": status})
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("policy_dir", nargs="?", default=os.path.join(SPIKE, "xacml"))
    ap.add_argument("--out", default=os.path.join(HERE, "out", "google"))
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    plan = translate(a.policy_dir)
    json.dump({k: v for k, v in plan.items() if k != "ir"}, open(os.path.join(a.out, "plan.json"), "w"), indent=2)
    json.dump(plan["untranslatable"], open(os.path.join(a.out, "untranslatable.json"), "w"), indent=2)
    res = {"cases": case_table(plan), "I6": soundness(a.policy_dir, plan),
           "Y4_allow_crm_without_tool_name": soundness(a.policy_dir, plan, extra_allow={"effect": "ALLOW", "cel_ir": ("any",)}),
           "Y5_dry_run": soundness(a.policy_dir, plan, dry_run=True)}
    json.dump(res, open(os.path.join(a.out, "results.json"), "w"), indent=2)
    for r in res["cases"]:
        print(r)
    for k in ("I6", "Y4_allow_crm_without_tool_name", "Y5_dry_run"):
        print(k, res[k]["sound"], res[k].get("counterexample"))
    for u in plan["untranslatable"]:
        print("UNTRANSLATABLE" if u["status"] == "UNTRANSLATABLE" else u["status"], u["rule"], u["reasons"][0][:110])


if __name__ == "__main__":
    main()

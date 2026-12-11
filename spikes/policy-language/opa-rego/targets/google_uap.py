"""Prototype: Rego agent plane -> Google IAM Unified Access Policy (UAP) for
Agent Gateway egress, plus a per-rule untranslatable report.

Method: partially evaluate `data.authz.agent.allow` and `.deny` with
input.user, input.args and input.tool unknown (the agent is known). Every
residual literal is classified by the unknown it references:
  input.tool.name / input.tool.server / input.tool.annotations.*  -> UAP CEL
  input.user.*   -> UNTRANSLATABLE (UAP sees only the agent identity)
  input.args.*   -> UNTRANSLATABLE (UAP CEL has no tool-argument attributes)
An ALLOW query with any untranslatable literal is NOT emitted (dropping the
literal would widen access); it goes to the untranslatable report. A DENY
query with an untranslatable literal would also be dropped (dropping a deny
widens access) and reported. Result: a sound under-approximation.
Writes out/google/*.
"""
from __future__ import annotations

import json
import sys
from itertools import product
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import spike  # noqa: E402

AGENT = ("principal://agents.global.org-123456789012.system.id.goog/resources/aiplatform/projects/"
         "my-project/locations/us-central1/reasoningEngines/sales-assistant")
PERM = "iap.googleapis.com/resources.egressViaIAP"
GATEWAY = "//networkservices.googleapis.com/projects/my-project/locations/us-central1/agentGateways/egress-gw"
OUT = spike.OUT / "google"
MCP = "destination.agent_registry.mcp_server"


def literal(e) -> tuple[str, str | None, str]:
    """-> (kind, cel or None, readable source text)."""
    t = e["terms"]
    op = ".".join(str(x["value"]) for x in t[0]["value"])
    args = t[1:]
    refs = [a for a in args if a["type"] == "ref"]
    consts = [a for a in args if a["type"] != "ref"]
    path = [str(x["value"]) for x in refs[0]["value"]] if refs else []
    text = ("not " if e.get("negated") else "") + f"{op}({', '.join('.'.join(str(x['value']) for x in a['value']) if a['type'] == 'ref' else json.dumps(a['value']) for a in args)})"
    if path[:2] == ["input", "user"]:
        return "end_user", None, text
    if path[:2] == ["input", "args"]:
        return "argument", None, text
    if path[:2] == ["input", "tool"] and op in ("eq", "equal") and len(consts) == 1:
        v = consts[0]["value"]
        neg = e.get("negated")
        if path[2:] == ["name"]:
            server, name = v.split(".", 1)
            cel = f'({MCP}.name == "{server}" && {MCP}.tool.name == "{name}")'
            return "tool", (f"!{cel}" if neg else cel), text
        if path[2] == "annotations" and len(path) == 4 and isinstance(v, bool):
            return "tool", f"{MCP}.tool.annotations.{path[3]} {'!=' if neg else '=='} {str(v).lower()}", text
    return "other", None, text


def build(opa) -> dict:
    inp = {"agent": {"id": spike.AGENT_ID}}
    unknowns = ["input.user", "input.args", "input.tool"]
    rep = {"rules": [], "untranslatable": [], "assumptions": [
        "Egress default deny; DENY rules are evaluated before ALLOW (IAM order); policy bound to the egress Agent Gateway",
        "The sales_assistant agent has an Agent Identity and reaches crm only through the gateway (hole class 8c.1 out of model)",
        "MCP server crm is registered in Agent Registry under the name `crm`; tool annotations come from the server's own declaration (8c.5: self-declared, flagged)",
        "No classic allow policy grants roles/iap.egressor to the agent (8c.10), and no role:/wildcard permissions (8c.11)",
        "UAP CEL semantics for a missing annotation are UNVERIFIED; the DENY rule only fires when destructive_hint == true is declared",
    ]}
    for decision, effect in (("deny", "DENY"), ("allow", "ALLOW")):
        res = opa._post("/v1/compile", {"query": f"data.authz.agent.{decision} == true", "input": inp, "unknowns": unknowns})
        for i, q in enumerate(res.get("result", {}).get("queries", [])):
            lits = [literal(e) for e in q]
            bad = [(k, txt) for k, cel, txt in lits if cel is None]
            src = "A3" if decision == "deny" else ("A1/A0" if any("lookup_customer" in t for _, _, t in lits) else "A2")
            if bad:
                rep["untranslatable"].append({
                    "source_rule": src, "effect": effect, "residual": [t for _, _, t in lits],
                    "blocking_literals": [{"kind": k, "literal": t, "why": {
                        "end_user": "UAP rules are evaluated against the agent identity only; no end-user attribute exists in UAP CEL",
                        "argument": "UAP CEL has no tool-argument attributes; authz policy params match names, not values",
                        "other": "no CEL equivalent"}[k]} for k, t in bad],
                    "consequence": "rule NOT emitted; calls it would allow are denied on Google (completeness gap, fail closed)"
                    if effect == "ALLOW" else "deny NOT emitted: UNSOUND - compilation must fail",
                })
                continue
            cel = " && ".join(c for _, c, _ in lits)
            rep["rules"].append({"description": f"{src}: generated from residual of authz.agent.{decision}",
                                 "effect": effect, "principals": [AGENT],
                                 "operation": {"permissions": [PERM]},
                                 "conditions": {"iap.googleapis.com": {"expression": cel}},
                                 "source": {"rules": [src], "residual": [t for _, _, t in lits]}})
    return rep


def uap_document(rep: dict) -> dict:
    return {"accessPolicy": {"displayName": "crm-agent-egress",
                             "details": {"rules": [{k: r[k] for k in ("description", "effect", "principals", "operation", "conditions")}
                                                   for r in rep["rules"]]}},
            "policyBinding": {"target": {"resource": GATEWAY}, "policyKind": "ACCESS"},
            "rollout": {"initial": "DRY_RUN", "promote_to": "ENFORCED", "gate": "dry-run logs show no unexpected DENY for 7 days"}}


# --------------------------------------------------- effective-access model
def cel_eval(expr: str, tool: str, ann: dict) -> bool:
    server, name = tool.split(".", 1)
    env = expr
    env = env.replace(f'{MCP}.name', repr(server)).replace(f'{MCP}.tool.name', repr(name))
    for k in ("destructive_hint", "read_only_hint", "idempotent_hint", "open_world_hint"):
        env = env.replace(f"{MCP}.tool.annotations.{k}", repr(ann.get(k)))
    env = env.replace("&&", " and ").replace("||", " or ").replace("!(", " not (").replace("true", "True").replace("false", "False")
    return bool(eval(env, {"__builtins__": {}}, {}))  # noqa: S307 - our own generated, CEL-subset text


def google_allows(rules: list[dict], tool: str, ann: dict, y: dict) -> bool:
    if y.get("dry_run"):
        return True  # Y5: binding in DRY_RUN; denials are only logged
    rules = rules + y.get("extra_rules", [])
    match = lambda r: cel_eval(r["conditions"]["iap.googleapis.com"]["expression"], tool, ann) if r.get("conditions") else True  # noqa: E731
    if any(r["effect"] == "DENY" and match(r) for r in rules):
        return False
    return any(r["effect"] == "ALLOW" and match(r) for r in rules)


def check(rep: dict, opa, y: dict | None = None) -> dict:
    """Exhaustive over catalog roles x tools (registered + one added later) x
    sample amounts: soundness (Google allow => source allow) and parity on
    the scenario's agent cases."""
    y = y or {}
    cat = spike.CATALOG
    tools = dict(cat["tools"])
    tools["crm.export_all_customers"] = {"server": "crm", "name": "crm.export_all_customers", "annotations": {}}
    unsound, gaps, n = [], [], 0
    for (role, attrs), (tn, meta), amt in product(cat["principals"].items(), tools.items(), [None, 1, 500, 500.01, 9999, 10001]):
        inp = {"agent": {"id": spike.AGENT_ID}, "user": attrs, "tool": meta, "args": {} if amt is None else {"amount": amt}}
        src = bool(opa.data("authz/agent", inp).get("allow"))
        g = google_allows(rep["rules"], tn, meta.get("annotations", {}), y)
        n += 1
        if g and not src:
            unsound.append({"on_behalf_of": role, "tool": tn, "amount": amt})
        if src and not g:
            gaps.append({"on_behalf_of": role, "tool": tn, "amount": amt})
    parity = []
    for c in spike.expected_cases()["agent_plane"]:
        meta = tools.get(c["tool"])
        g = google_allows(rep["rules"], c["tool"], meta.get("annotations", {}), y)
        parity.append({"id": c["id"], "expected": c["decision"], "google": "allow" if g else "deny"})
    return {"checked": n, "assurance": "exhaustive (catalog roles x 4 tools x 6 amounts); CEL evaluated by the spike's own model",
            "sound": not unsound, "unsound_examples": unsound[:5], "completeness_gaps": len(gaps), "gap_examples": gaps[:5],
            "agent_case_parity": f"{sum(p['expected'] == p['google'] for p in parity)}/{len(parity)}",
            "parity_mismatches": [p for p in parity if p["expected"] != p["google"]]}


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    with spike.opa_server() as opa:
        rep = build(opa)
        y4 = {"extra_rules": [{"effect": "ALLOW", "conditions": {"iap.googleapis.com": {"expression": f'{MCP}.name == "crm"'}}}]}
        res = {"reference": check(rep, opa), "Y4 ALLOW on crm with no tool.name": check(rep, opa, y4),
               "Y5 binding left in DRY_RUN": check(rep, opa, {"dry_run": True})}
    (OUT / "uap.json").write_text(json.dumps(uap_document(rep), indent=1))
    (OUT / "untranslatable.json").write_text(json.dumps(rep["untranslatable"], indent=1))
    (OUT / "i6.json").write_text(json.dumps(res, indent=1))
    print(f"emitted rules: {[(r['effect'], r['source']['rules']) for r in rep['rules']]}")
    for u in rep["untranslatable"]:
        print(f"UNTRANSLATABLE {u['source_rule']} {u['effect']}: " + "; ".join(f"{b['kind']}: {b['literal']}" for b in u["blocking_literals"]))
    for k, v in res.items():
        print(f"{k}: sound={v['sound']} {v['unsound_examples'][:1]} gaps={v['completeness_gaps']} parity={v['agent_case_parity']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

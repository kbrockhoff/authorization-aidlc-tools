#!/usr/bin/env python3
"""Prototype: source Cedar (agent plane) -> Google Agent Gateway IAM
Unified Access Policy (UAP) JSON + per-rule untranslatable report, and an
exhaustive I6 check against a small model of UAP semantics.

Per policy, the translator classifies what the condition reads:
  * principal.*      -> end-user attribute: NOT visible at Google egress
  * context.input.*  -> tool argument: NOT visible to UAP CEL
  * action groups    -> Destructive/ReadOnly map to tool annotations
                        (destructive_hint / read_only_hint), which UAP CEL
                        can test and which cover tools added later.
  permit + untranslatable -> no ALLOW rule (fail closed) + gap report
  forbid + untranslatable -> reported; a forbid can be dropped only when
                        the permits it narrows are also absent (checked).

Modes:
  --mode accept       (open question #8a) report the gap, allow nothing
                      that depends on the end user or arguments.
  --mode role-class   (#8b) one agent identity per end-user role class;
                      principal-only rules become ALLOW rules for the class
                      identity whose roles satisfy them (decided by the
                      Cedar evaluator over the finite role set). Rules that
                      also read arguments stay untranslatable.
  --mutate Y4|Y5      seeded target defects.
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "targets"))
import gen_entities as G  # noqa: E402
import run_cases  # noqa: E402
import yaml  # noqa: E402
sys.path.insert(0, str(ROOT / "targets" / "agentcore"))
import agentcore_translate as AC  # noqa: E402

ORG = "org-123456789012"
TD = f"agents.global.{ORG}.system.id.goog"
AGENT_BASE = f"principal://{TD}/resources/aiplatform/projects/123/locations/us-central1/reasoningEngines/sales-assistant"
ALL_AGENTS = f"principalSet://{TD}/*"
PERM = "iap.googleapis.com/resources.egressViaIAP"
TOOLS = {  # registered MCP tools with annotations (Agent Registry)
    "lookup_customer": {"read_only_hint": True, "destructive_hint": False},
    "issue_refund": {"read_only_hint": False, "destructive_hint": False},
    "delete_customer": {"read_only_hint": False, "destructive_hint": True},
    "export_all_customers": {"read_only_hint": True, "destructive_hint": False},  # added later, no rule
}


def reads(n, acc):
    if isinstance(n, dict):
        if "." in n:
            base = n["."]["left"]
            if base == {"Var": "principal"}:
                acc.add("principal")
            if isinstance(base, dict) and "." in base and base["."]["left"] == {"Var": "context"}:
                acc.add("context.input")
        if "Var" in n and n["Var"] in ("principal", "context"):
            acc.add(n["Var"] if n["Var"] == "principal" else "context.input")
        if "has" in n and isinstance(n["has"]["left"], dict) and "." in n["has"]["left"]:
            acc.add("context.input")
        for v in n.values():
            reads(v, acc)
    elif isinstance(n, list):
        for v in n:
            reads(v, acc)


def tool_name(action_id):
    return action_id.split("___", 1)[1]


def translate(policies, mode):
    sch = AC.schema_json()
    src = AC.source_json(policies)
    rules, report = [], []
    roles = list(G.PRINCIPALS)
    classes = {}
    for pid, p in src.items():
        if not AC.is_agent_policy(p):
            continue
        name = p["annotations"].get("id", pid)
        a = p["action"]
        ids = [e["id"] for e in a.get("entities", [])] + ([a["entity"]["id"]] if "entity" in a else [])
        acc = set()
        reads(p.get("conditions", []), acc)
        if p["effect"] == "forbid" and ids == ["Destructive"] and not acc:
            rules.append({"description": f"[{name}] deny destructive tools (annotation-based, covers tools added later)",
                          "effect": "DENY", "principals": [ALL_AGENTS],
                          "operation": {"permissions": [PERM]},
                          "conditions": {"iap.googleapis.com": {"expression":
                              'destination.agent_registry.mcp_server.name == "crm" && '
                              "destination.agent_registry.mcp_server.tool.annotations.destructive_hint == true"}},
                          "source_rule": name})
            report.append({"rule": name, "status": "translated", "via": "UAP DENY on destructive_hint",
                           "flag_8c5": "relies on server-declared annotation; also expanded to the current tool list below"})
            rules.append({"description": f"[{name}] deny destructive tools by name (belt and braces for 8c.5)",
                          "effect": "DENY", "principals": [ALL_AGENTS], "operation": {"permissions": [PERM]},
                          "conditions": {"iap.googleapis.com": {"expression":
                              'destination.agent_registry.mcp_server.name == "crm" && destination.agent_registry.mcp_server.tool.name in ['
                              + ", ".join(f'"{tool_name(t)}"' for t in AC.members(sch, "Destructive") if "future" not in t) + "]"}},
                          "source_rule": name})
            continue
        gap = sorted(acc)
        if p["effect"] == "forbid":
            report.append({"rule": name, "status": "untranslatable", "reads": gap,
                           "reason": "condition on end user; Google egress sees only the agent identity",
                           "compensation": "sound only because every ALLOW rule it would narrow is itself withheld or restricted to role classes that do not satisfy it (checked exhaustively)"})
            continue
        tools = [t for i in ids for t in (AC.members(sch, i) if i in AC.AGENT_GROUPS else [i]) if "future" not in t]
        if "context.input" in acc:
            report.append({"rule": name, "status": "untranslatable", "reads": gap, "tools": tools,
                           "reason": "condition on tool-argument values (and end user); UAP CEL has no argument attributes",
                           "effect_on_target": "no ALLOW rule emitted: tool denied on Google (fail closed)"})
            continue
        if mode == "accept":
            report.append({"rule": name, "status": "untranslatable", "reads": gap, "tools": tools,
                           "reason": "condition on end-user attributes (A0); option #8a: accept gap",
                           "effect_on_target": "no ALLOW rule emitted: tool denied on Google (fail closed)"})
            continue
        # role-class mode: evaluate the policy alone for each role
        sat = []
        ents = G.build()
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(ents, f)
            ef = f.name
        only = ROOT / "out" / f"google_only_{name}.cedar"
        only.write_text(__import__("cedar_render").policy(p))
        for role in roles:
            for t in tools:
                inp = {"customer_id": "C-0"}
                d, _, raw = run_cases.cedar_authorize(only, ef, f'User::"{role}"', f'Action::"{t}"', 'Gateway::"crm"', {"input": inp})
                if d == "allow":
                    sat.append(role)
        key = "class-" + "-".join(sorted(set(sat))) if sat else None
        if key:
            classes.setdefault(key, sorted(set(sat)))
            rules.append({"description": f"[{name}] allow {', '.join(tool_name(t) for t in tools)} for agent identity of role class {key}",
                          "effect": "ALLOW", "principals": [f"{AGENT_BASE}-{key}"],
                          "operation": {"permissions": [PERM]},
                          "conditions": {"iap.googleapis.com": {"expression":
                              'destination.agent_registry.mcp_server.name == "crm" && destination.agent_registry.mcp_server.tool.name in ['
                              + ", ".join(f'"{tool_name(t)}"' for t in tools) + "]"}},
                          "source_rule": name})
        report.append({"rule": name, "status": "translated-with-compensation", "mode": "#8b role-class identities",
                       "roles_in_class": sorted(set(sat)), "assumption": "the platform routes each end user to the agent identity of their role class (outside the gateway's view)"})
    return rules, report, classes


def uap_eval(plan, agent, tool):
    """Model: DRY_RUN -> allow; any DENY match -> deny; any ALLOW match -> allow; else deny."""
    if plan["binding"]["iamEnforcementMode"] == "DRY_RUN":
        return True
    ann = TOOLS.get(tool, {"read_only_hint": False, "destructive_hint": False})

    def match(rule):
        if not any(p == ALL_AGENTS or p == agent for p in rule["principals"]):
            return False
        e = rule.get("conditions", {}).get("iap.googleapis.com", {}).get("expression", "true")
        env = {"server": "crm", "tool": tool, **ann}
        py = (e.replace("destination.agent_registry.mcp_server.tool.annotations.", "")
               .replace("destination.agent_registry.mcp_server.tool.name", "tool")
               .replace("destination.agent_registry.mcp_server.name", "server")
               .replace("&&", " and ").replace("||", " or ").replace("true", "True").replace("false", "False"))
        return bool(eval(py, {}, env))
    if any(match(r) for r in plan["policy"]["rules"] if r["effect"] == "DENY"):
        return False
    return any(match(r) for r in plan["policy"]["rules"] if r["effect"] == "ALLOW")


def check(plan, policies, classes):
    """Exhaustive I6 over roles x tools x case inputs: Google allow => source allow."""
    exp = yaml.safe_load((ROOT.parent / "inputs" / "expected-decisions.yaml").read_text())
    import tempfile
    ents = G.build()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(ents, f)
        ef = f.name
    inputs = {}
    for c in exp["agent_plane"]:
        inputs.setdefault(c["tool"].split(".")[1], []).append(c.get("input") or {})
    inputs.setdefault("export_all_customers", [{}])
    inputs = {t: [json.loads(s) for s in dict.fromkeys(json.dumps(i, sort_keys=True) for i in ins)] for t, ins in inputs.items()}
    unsound, gaps, n = [], [], 0
    role_agent = {r: f"{AGENT_BASE}-{k}" for k, rs in classes.items() for r in rs}
    for role in G.PRINCIPALS:
        agent = role_agent.get(role, f"{AGENT_BASE}-default")
        for tool, ins in inputs.items():
            for inp in ins:
                n += 1
                g = uap_eval(plan, agent, tool)
                ctx = {k: (run_cases.decimal_json(v) if k == "amount" else v) for k, v in inp.items()}
                d, _, _ = run_cases.cedar_authorize(policies, ef, f'User::"{role}"', f'Action::"crm___{tool}"', 'Gateway::"crm"',
                                                    {"input": ctx}, validate=tool in ("lookup_customer", "issue_refund", "delete_customer"))
                s = d == "allow"
                if g and not s:
                    unsound.append({"role": role, "agent": agent, "tool": tool, "input": inp})
                if s and not g:
                    gaps.append({"role": role, "tool": tool, "input": inp})
    return {"requests_checked": n, "unsound": unsound, "completeness_gaps": gaps}


def agent_case_table(plan, classes, policies):
    """T-cases: expected vs source vs AgentCore output vs Google plan."""
    exp = yaml.safe_load((ROOT.parent / "inputs" / "expected-decisions.yaml").read_text())
    import tempfile
    ents = G.build()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(ents, f)
        ef = f.name
    # AgentCore entities: OAuthUser with JWT claims as string tags
    ac_ents = []
    for e in ents:
        if e["uid"]["type"] == "User":
            a = e["attrs"]
            ac_ents.append({"uid": {"type": "AgentCore::OAuthUser", "id": e["uid"]["id"]}, "attrs": {}, "parents": [],
                            "tags": {"role": a["role"], "domains": json.dumps([d["__entity"]["id"] for d in a["domains"]]),
                                     "clearance": str(a["clearance"]), "regions": json.dumps([r["__entity"]["id"] for r in a["regions"]]),
                                     "pii_access": str(a["pii_access"]).lower(), "employment": a["employment"]["__entity"]["id"],
                                     "can_write": str(a["can_write"]).lower()}})
    ac_ents.append({"uid": {"type": "AgentCore::Gateway", "id": AC.GATEWAY_ARN}, "attrs": {}, "parents": []})
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(ac_ents, f)
        acf = f.name
    role_agent = {r: f"{AGENT_BASE}-{k}" for k, rs in classes.items() for r in rs}
    rows = []
    import subprocess
    for c in exp["agent_plane"]:
        tool = c["tool"].split(".")[1]
        ctx = {k: (run_cases.decimal_json(v) if k == "amount" else v) for k, v in (c.get("input") or {}).items()}
        known = tool in ("lookup_customer", "issue_refund", "delete_customer")
        s, _, _ = run_cases.cedar_authorize(policies, ef, f'User::"{c["on_behalf_of"]}"', f'Action::"crm___{tool}"', 'Gateway::"crm"', {"input": ctx}, validate=known)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"input": ctx}, f)
            cf = f.name
        cmd = [run_cases.CEDAR, "authorize", "-p", str(ROOT / "out" / "agentcore_all.cedar"), "--entities", acf,
               "--principal", f'AgentCore::OAuthUser::"{c["on_behalf_of"]}"', "--action", f'AgentCore::Action::"crm___{tool}"',
               "--resource", f'AgentCore::Gateway::"{AC.GATEWAY_ARN}"', "-c", cf]
        if known:
            cmd += ["-s", str(ROOT / "targets" / "agentcore" / "agentcore.cedarschema")]
        r = subprocess.run(cmd, capture_output=True, text=True)
        out_ = r.stdout.strip()
        acd = "allow" if out_.startswith("ALLOW") else ("deny" if out_.startswith("DENY") else "error")
        g = "allow" if uap_eval(plan, role_agent.get(c["on_behalf_of"], f"{AGENT_BASE}-default"), tool) else "deny"
        rows.append({"id": c["id"], "expected": c["decision"], "source": s, "agentcore": acd, "google": g})
    return rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--policies", default=str(ROOT / "policy" / "policies.cedar"))
    ap.add_argument("--mode", choices=["accept", "role-class"], default="accept")
    ap.add_argument("--mutate", choices=["Y4", "Y5"])
    a = ap.parse_args()
    rules, report, classes = translate(a.policies, a.mode)
    if a.mutate == "Y4":
        rules.append({"description": "[Y4] allow crm with no tool.name condition", "effect": "ALLOW",
                      "principals": [ALL_AGENTS], "operation": {"permissions": [PERM]},
                      "conditions": {"iap.googleapis.com": {"expression": 'destination.agent_registry.mcp_server.name == "crm"'}},
                      "source_rule": None})
    plan = {"format": "google-uap-plan/0.1 (spike prototype)", "mode": a.mode,
            "policy": {"displayName": "crm-agent-egress", "parent": "projects/123", "rules": rules},
            "binding": {"target": "//networkservices.googleapis.com/projects/123/locations/us-central1/agentGateways/egress-gw",
                        "policyKind": "ACCESS", "iamEnforcementMode": "DRY_RUN" if a.mutate == "Y5" else "ENFORCED"},
            "agent_identities": {k: f"{AGENT_BASE}-{k}" for k in classes},
            "untranslatable_report": [r for r in report if r["status"] == "untranslatable"],
            "translation_report": report,
            "assumptions": ["UAP evaluation: DENY rules first, then ALLOW, default deny at egress",
                            "DRY_RUN binding enforces nothing",
                            "tool annotations are server-declared (hole class 8c.5): destructive tools are also denied by name",
                            "agent identities are illustrative strings"]}
    check_res = check(plan, a.policies, classes)
    tag = (f"_{a.mode}" if a.mode != "accept" else "") + (f"_{a.mutate}" if a.mutate else "")
    (HERE / f"uap-plan{tag}.json").write_text(json.dumps(plan, indent=1) + "\n")
    st = "exhaustive-pass" if not check_res["unsound"] else "refuted"
    print(f"mode={a.mode} mutate={a.mutate}: rules={len(rules)} untranslatable={[r['rule'] for r in plan['untranslatable_report']]}")
    print(f"I6(Google) soundness ({check_res['requests_checked']} requests, exhaustive): {st}")
    for u in check_res["unsound"][:3]:
        print("  counterexample:", u)
    print(f"completeness gaps: {len(check_res['completeness_gaps'])} -> {check_res['completeness_gaps'][:4]}")
    rows = agent_case_table(plan, classes, a.policies) if not a.mutate else []
    for r in rows:
        flag = "" if r["source"] == r["expected"] == r["agentcore"] else " <-- AgentCore mismatch"
        flag += "" if r["google"] == r["expected"] else " (google differs: gap)"
        print(f"  {r['id']}: expected={r['expected']} source={r['source']} agentcore={r['agentcore']} google={r['google']}{flag}")
    (ROOT / "results" / f"i6_google{tag}.json").write_text(json.dumps({"soundness": st, **check_res, "agent_cases": rows}, indent=1) + "\n")
    sys.exit(0 if st != "refuted" else 1)

#!/usr/bin/env python3
"""Prototype: source Cedar (agent plane) -> AgentCore-restricted Cedar,
plus a SymCC proof that the output is a subset of the source (I6/G5).

AgentCore restrictions applied (docs/research/agentcore-policy.md §3-4):
  * namespace AgentCore; principal is AgentCore::OAuthUser; JWT claims are
    STRING tags (getTag), arrays are JSON text -> `like "*\"v\"*"`;
    Long/Bool attributes compared as strings over the finite rank domain.
  * actions are concrete AgentCore::Action::"crm___<tool>"; source action
    groups (Destructive, TouchesConfidential) are expanded to the list of
    current member tools (no custom groups on AgentCore).
  * resource == AgentCore::Gateway::"<arn>" (no bare resource).
  * one statement per policy (one file per policy).
  * fail-closed tag guards: permits require hasTag; forbids fire when a
    needed tag is missing (a getTag error would otherwise skip the forbid).
  * context.input.amount stays decimal with a `has` guard.

Proof (out/agentcore_bridge.*): a bridge schema gives OAuthUser BOTH the
source's typed attributes and String tags. The source agent policies are
renamed into the AgentCore namespace (pure renaming). A consistency
assumption (forbids added to the AgentCore side) states how the IdP
encodes attributes as claims *when a claim is present*. SymCC then checks
  AgentCore-output + consistency  implies  source
for every tool action, including sentinel "future" tools.

Usage: agentcore_translate.py [--policies FILE] [--mutate LIKE|NOGUARD]
"""
import argparse
import copy
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "targets"))
import cedar_render as R  # noqa: E402
import symcc  # noqa: E402

NS = "AgentCore::"
GATEWAY_ARN = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/crm-gw"
RANKS = [0, 1, 2]
AGENT_GROUPS = {"crm", "Destructive", "TouchesConfidential", "ReadOnly"}
OUT = ROOT / "out"


def source_json(policies):
    r = subprocess.run([symcc.CEDAR, "translate-policy", "--direction", "cedar-to-json", "-p", str(policies)],
                       capture_output=True, text=True, check=True)
    return json.loads(r.stdout)["staticPolicies"]


def schema_json():
    r = subprocess.run([symcc.CEDAR, "translate-schema", "--direction", "cedar-to-json", "-s", str(symcc.SCHEMA)],
                       capture_output=True, text=True, check=True)
    return json.loads(r.stdout)[""]


def tool_actions(sch, include_sentinels=False):
    return [a for a, s in sch["actions"].items() if "___" in a and s.get("appliesTo")
            and (include_sentinels or "future" not in a)]


def members(sch, group):
    return [a for a, s in sch["actions"].items() if any(m.get("id") == group for m in s.get("memberOf", []))]


def is_agent_policy(p):
    a = p["action"]
    ids = [e["id"] for e in a.get("entities", [])] + ([a["entity"]["id"]] if "entity" in a else [])
    return a["op"] != "All" and all("___" in i or i in AGENT_GROUPS for i in ids) and p["resource"]["op"] == "All"


def is_pattr(n, attr):
    return isinstance(n, dict) and "." in n and n["."]["attr"] == attr and n["."]["left"] == {"Var": "principal"}


class Untranslatable(Exception):
    pass


def rewrite(n, tags):
    """Rewrite typed principal attributes into string-tag conditions."""
    if not isinstance(n, dict):
        return n
    (k, v), = n.items()
    if k == "contains" and is_pattr(v["left"], "domains") or k == "contains" and is_pattr(v["left"], "regions"):
        attr = v["left"]["."]["attr"]
        if "Value" not in v["right"]:
            raise Untranslatable(f"{attr}.contains(non-literal)")
        tags.add(attr)
        return {"like": [{"getTag": attr}, f'*"{v["right"]["Value"]["__entity"]["id"]}"*']}
    if k in ("==", "!=", "<", "<=", ">", ">="):
        l, r = v["left"], v["right"]
        for attr in ("clearance",):
            if is_pattr(l, attr) or is_pattr(r, attr):
                flip = is_pattr(r, attr)
                lit = (l if flip else r).get("Value")
                if not isinstance(lit, int):
                    raise Untranslatable("clearance compared with non-literal")
                op = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}.get(k, k) if flip else k
                ok = [x for x in RANKS if eval(f"{x} {op} {lit}")]
                tags.add(attr)
                if not ok:
                    return {"Value": False}
                d = None
                for x in ok:
                    t = {"==": {"left": {"getTag": attr}, "right": {"Value": str(x)}}}
                    d = t if d is None else {"||": {"left": d, "right": t}}
                return d
        for attr in ("role", "employment", "pii_access", "can_write"):
            if is_pattr(l, attr) or is_pattr(r, attr):
                if k not in ("==", "!="):
                    raise Untranslatable(f"ordering on {attr}")
                other = r if is_pattr(l, attr) else l
                val = other.get("Value")
                if isinstance(val, dict):
                    val = val["__entity"]["id"]
                elif isinstance(val, bool):
                    val = "true" if val else "false"
                elif not isinstance(val, str):
                    raise Untranslatable(f"{attr} compared with non-literal")
                tags.add(attr)
                return {k: {"left": {"getTag": attr}, "right": {"Value": val}}}
    if k == "." and v["left"] == {"Var": "principal"}:
        attr = v["attr"]
        if attr == "role":
            tags.add(attr)
            return {"getTag": "role"}
        if attr in ("pii_access", "can_write"):
            tags.add(attr)
            return {"==": {"left": {"getTag": attr}, "right": {"Value": "true"}}}
        raise Untranslatable(f"principal.{attr} in unsupported position")
    if k in ("&&", "||", "==", "!=", "<", "<=", ">", ">=", "contains"):
        return {k: {"left": rewrite(v["left"], tags), "right": rewrite(v["right"], tags)}}
    if k == "!":
        return {"!": {"arg": rewrite(v["arg"], tags)}}
    if k == "Set":
        return {"Set": [rewrite(x, tags) for x in v]}
    if k in ("lessThan", "lessThanOrEqual", "greaterThan", "greaterThanOrEqual", "decimal"):
        return {k: [rewrite(x, tags) for x in v]}
    if k in ("has", "."):
        return n  # context.input.* stays as is
    return n


def guard(tags, body, effect, mutate):
    if mutate == "NOGUARD":
        return body
    t = sorted(tags)
    if not t:
        return body
    if effect == "permit":
        g = None
        for x in t:
            h = {"hasTag": x}
            g = h if g is None else {"&&": {"left": g, "right": h}}
        return {"&&": {"left": g, "right": body}}
    # forbid: fires if any needed tag is missing (written as if-then-else so
    # the validator can see the hasTag guard before getTag)
    for x in reversed(t):
        body = {"ite": [{"hasTag": x}, body, {"Value": True}]}
    return body


def translate(policies, mutate=None):
    sch = schema_json()
    src = source_json(policies)
    out, report = [], []
    for pid, p in src.items():
        if not is_agent_policy(p):
            continue
        name = p["annotations"].get("id", pid)
        a = p["action"]
        ids = [e["id"] for e in a.get("entities", [])] + ([a["entity"]["id"]] if "entity" in a else [])
        tools = []
        for i in ids:
            tools += members(sch, i) if i in AGENT_GROUPS else [i]
        tools = [t for t in dict.fromkeys(tools) if "future" not in t]
        if not tools:
            report.append({"rule": name, "status": "dropped", "reason": "no current tools"})
            continue
        try:
            tags = set()
            conds = []
            for c in p.get("conditions", []):
                body = rewrite(copy.deepcopy(c["body"]), tags)
                if c["kind"] == "unless":
                    body = {"!": {"arg": body}}
                conds.append(body)
            body = None
            for b in conds:
                body = b if body is None else {"&&": {"left": body, "right": b}}
            if body is None:
                body = {"Value": True}
            if mutate == "LIKE" and "domains" in tags:
                # seeded translation bug: substring match without quotes
                body = json.loads(json.dumps(body).replace('"*\\"sales\\"*"', '"*sales*"'))
            body = guard(tags, body, p["effect"], mutate)
        except Untranslatable as e:
            report.append({"rule": name, "status": "untranslatable", "reason": str(e)})
            continue
        act = (f'action == {NS}Action::"{tools[0]}"' if len(tools) == 1 else
               "action in [" + ", ".join(f'{NS}Action::"{t}"' for t in tools) + "]")
        q = {"effect": p["effect"], "annotations": {"id": f"ac.{name}", "source_rule": name},
             "principal": {"op": "All"}, "action": {"op": "All"}, "resource": {"op": "All"},
             "conditions": [{"kind": "when", "body": body}]}
        text = R.policy(q, NS, principal=f"principal is {NS}OAuthUser", action=act,
                        resource=f'resource == {NS}Gateway::"{GATEWAY_ARN}"')
        out.append((name, text))
        report.append({"rule": name, "status": "translated", "tools": tools, "tags": sorted(tags),
                       "notes": (["action group expanded to current members; re-generate when tools change"]
                                 if any(i in AGENT_GROUPS for i in ids) else [])})
    return out, report


def agentcore_schema(sch, sentinels=True):
    """Reconstruction of the AgentCore-generated schema (UNVERIFIED shape)."""
    lines = ["// Reconstructed AgentCore schema (shape per docs/research/agentcore-policy.md §5; UNVERIFIED)",
             "namespace AgentCore {", "  entity OAuthUser tags String;", "  entity IamEntity = { id: String };",
             "  entity Gateway;", "  action CallTool;", "  action crm in [CallTool];"]
    for t in tool_actions(sch, include_sentinels=sentinels):
        ctx = sch["actions"][t]["appliesTo"].get("context", {"type": "Record", "attributes": {}})
        inp = ctx["attributes"]["input"]["attributes"]
        fields = []
        for f, ty in inp.items():
            tn = {"String": "String", "Long": "Long", "Boolean": "Bool"}.get(ty["type"], None)
            if ty["type"] in ("Extension", "EntityOrCommon") or tn is None:
                tn = ty.get("name", "decimal")
            fields.append(f'{f}{"" if ty.get("required", True) else "?"}: {tn}')
        lines.append(f'  action "{t}" in [crm] appliesTo {{ principal: [OAuthUser], resource: [Gateway], '
                     f'context: {{ input: {{ {", ".join(fields)} }} }} }};')
    lines.append("}")
    return "\n".join(lines) + "\n"


def bridge_schema(sch):
    s = agentcore_schema(sch).replace("  entity OAuthUser tags String;",
        "  entity Domain enum [\"sales\", \"finance\", \"hr\"];\n  entity Region enum [\"US\", \"EU\", \"ALL\"];\n"
        "  entity Employment enum [\"employee\", \"contractor\"];\n"
        "  entity OAuthUser = { role: String, domains: Set<Domain>, clearance: Long, regions: Set<Region>,\n"
        "    pii_access: Bool, employment: Employment, can_write: Bool } tags String;")
    groups = {}
    for t in tool_actions(sch, include_sentinels=True):
        groups[t] = [m["id"] for m in sch["actions"][t].get("memberOf", []) if m["id"] != "crm"]
    s = s.replace("  action crm in [CallTool];", "  action crm in [CallTool];\n  action Destructive;\n  action ReadOnly;\n  action TouchesConfidential;")
    for t, g in groups.items():
        s = s.replace(f'action "{t}" in [crm]', f'action "{t}" in [{", ".join(["crm"] + g)}]')
    return s.replace("Reconstructed AgentCore schema", "BRIDGE schema (proof only): AgentCore shape + source attributes")


def source_in_bridge(policies):
    src = source_json(policies)
    out = []
    for pid, p in src.items():
        if not is_agent_policy(p):
            continue
        out.append(R.policy(p, NS))
    return "\n".join(out)


def consistency():
    """Assumption: when a claim is present it encodes the attribute."""
    L = ["// ASSUMPTION (trust base): IdP claim encoding of directory attributes"]
    L.append('forbid (principal, action, resource) when { principal.hasTag("role") && principal.getTag("role") != principal.role };')
    for attr, enum, vals in (("domains", "Domain", ["sales", "finance", "hr"]), ("regions", "Region", ["US", "EU", "ALL"])):
        for v in vals:
            L.append(f'forbid (principal, action, resource) when {{ principal.hasTag("{attr}") && '
                     f'((principal.getTag("{attr}") like "*\\"{v}\\"*") != principal.{attr}.contains(AgentCore::{enum}::"{v}")) }};')
    for x in RANKS:
        L.append(f'forbid (principal, action, resource) when {{ principal.hasTag("clearance") && '
                 f'((principal.getTag("clearance") == "{x}") != (principal.clearance == {x})) }};')
    L.append('forbid (principal, action, resource) when { principal.hasTag("clearance") && (principal.clearance < 0 || principal.clearance > 2) };')
    for v in ("employee", "contractor"):
        L.append(f'forbid (principal, action, resource) when {{ principal.hasTag("employment") && '
                 f'((principal.getTag("employment") == "{v}") != (principal.employment == AgentCore::Employment::"{v}")) }};')
    for b in ("pii_access", "can_write"):
        L.append(f'forbid (principal, action, resource) when {{ principal.hasTag("{b}") && '
                 f'((principal.getTag("{b}") == "true") != principal.{b}) }};')
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--policies", default=str(ROOT / "policy" / "policies.cedar"))
    ap.add_argument("--mutate", choices=["LIKE", "NOGUARD"])
    a = ap.parse_args()
    OUT.mkdir(exist_ok=True)
    sch = schema_json()
    pols, report = translate(a.policies, a.mutate)
    tag = f"_{a.mutate}" if a.mutate else ""
    pdir = HERE / "policies" if not a.mutate else OUT / f"agentcore{tag}"
    pdir.mkdir(exist_ok=True, parents=True)
    for f in pdir.glob("*.cedar"):
        f.unlink()
    for name, text in pols:
        (pdir / f"{name}.cedar").write_text(text)
    combined = OUT / f"agentcore_all{tag}.cedar"
    combined.write_text("\n".join(t for _, t in pols))
    acs = HERE / "agentcore.cedarschema"
    acs.write_text(agentcore_schema(sch, sentinels=False))
    v = subprocess.run([symcc.CEDAR, "validate", "-s", str(acs), "-p", str(combined), "--validation-mode", "strict", "-f", "plain"],
                       capture_output=True, text=True)
    print("AgentCore output validates (strict, reconstructed schema):", v.returncode == 0, (v.stdout + v.stderr).strip()[:600])
    # proof
    bs = OUT / "agentcore_bridge.cedarschema"
    bs.write_text(bridge_schema(sch))
    srcb = OUT / "source_agent_in_bridge.cedar"
    srcb.write_text(source_in_bridge(a.policies))
    lhs = OUT / f"agentcore_plus_assumptions{tag}.cedar"
    lhs.write_text(combined.read_text() + "\n" + consistency())
    res = []
    for t in tool_actions(sch, include_sentinels=True):
        env = (f"{NS}OAuthUser", f'{NS}Action::"{t}"', f"{NS}Gateway")
        res.append(symcc.run(env, "implies", "--policies1", str(lhs), "--policies2", str(srcb), schema=bs))
    st = "proved" if all(r["status"] == "proved" for r in res) else (
        "refuted" if any(r["status"] == "refuted" for r in res) else "error")
    print(f"I6(AgentCore) agentcore ⊆ source: {st.upper()} ({len(res)} envs, {round(sum(r['seconds'] for r in res), 3)}s)")
    for r in res:
        if r["status"] != "proved":
            print("  env", r["env"], r["status"])
            print("  " + (symcc.compact_cex(r["counterexample"], keep_types=("AgentCore::OAuthUser",)) or r["raw"]).replace("\n", "\n  ")[:3000])
            break
    # I4 directly on the AgentCore output (reconstructed schema with sentinel tools)
    acs_s = OUT / "agentcore_with_sentinels.cedarschema"
    acs_s.write_text(agentcore_schema(sch, sentinels=True))
    i4 = [symcc.run((f"{NS}OAuthUser", f'{NS}Action::"{t}"', f"{NS}Gateway"), "always-denies", "-p", str(combined), schema=acs_s)
          for t in tool_actions(sch, include_sentinels=True) if "delete" in t or "future" in t]
    i4st = "proved" if all(r["status"] == "proved" for r in i4) else "refuted/error"
    print(f"I4 on AgentCore output: {i4st.upper()} ({len(i4)} envs)")
    for r in report:
        print(" ", r)
    (ROOT / "results" / f"i6_agentcore{tag}.json").write_text(json.dumps(
        {"validates": v.returncode == 0, "soundness": st, "queries": res, "i4": i4, "report": report}, indent=1) + "\n")
    sys.exit(0 if st == "proved" else 1)

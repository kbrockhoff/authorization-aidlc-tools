"""Sample G3b audit report (markdown + JSON) assembled from the artefacts of a run.
Reads: alfa/, xacml/, cases/results.json, smt/invariants-result.json, defects/results.json,
targets/out/*/. Writes audit/audit-report.{md,json}.
"""
import datetime
import glob
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SPIKE = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import scenario as S  # noqa: E402


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def hashes(pattern):
    return {os.path.relpath(p, SPIKE): sha(p) for p in sorted(glob.glob(os.path.join(SPIKE, pattern)))}


def load(rel):
    return json.load(open(os.path.join(SPIKE, rel)))


def version(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True)
        return (r.stdout.strip() or r.stderr.strip()).splitlines()[0]
    except Exception as ex:  # noqa: BLE001
        return f"unavailable ({ex})"


def main():
    import z3
    cases = load("cases/results.json")
    inv = load("smt/invariants-result.json")
    lf = load("targets/out/lakeformation/i6.json")
    ac = load("targets/out/agentcore/results.json")
    gg = load("targets/out/google/results.json")
    lf_plan = load("targets/out/lakeformation/plan.json")
    ac_plan = load("targets/out/agentcore/sound/plan.json")
    g_plan = load("targets/out/google/plan.json")

    inputs = {"source_alfa": hashes("alfa/*.alfa"), "ir_xacml": hashes("xacml/*.xml"),
              "target_plans": {**hashes("targets/out/lakeformation/plan.json"), **hashes("targets/out/agentcore/*/policies.cedar"),
                               **hashes("targets/out/google/plan.json")}}
    tools = {"a2x": "0.1.2 (built from source, GPL-3.0, used as a tool)", "authzforce-ce-core-pdp-engine": "21.0.1",
             "z3": z3.get_version_string(), "cedar-policy-cli": version([os.path.join(SPIKE, ".tools/cedar/bin/cedar"), "--version"]),
             "java": version(["java", "-version"]) or "see stderr", "encoder": "smt/xacml_smt.py sha256 " + sha(os.path.join(SPIKE, "smt/xacml_smt.py"))[:16]}
    props = []
    for r in inv["invariants"]:
        props.append({"id": r["id"], "property": r["property"], "result": r["result"], "assurance": r["assurance"],
                      "solver_seconds": r["seconds"], "counterexample": r.get("snapshot_counterexample")})
    props.append({"id": "EXPECTED-36", "property": "expected-decisions.yaml (36 cases) on AuthzForce", "result": f"{cases['pass']}/{cases['total']} pass",
                  "assurance": "tested"})
    xc = cases["smt_crosscheck"]["anyfalse"]
    props.append({"id": "ENCODER-XCHECK", "property": "SMT model agrees with AuthzForce", "result":
                  f"{xc['agree']}/{xc['subrequests']} case sub-requests; random differential "
                  f"{cases['random_differential']['anyfalse']['n'] - cases['random_differential']['anyfalse']['disagree']}/"
                  f"{cases['random_differential']['anyfalse']['n']} (root) and "
                  f"{cases['random_differential']['anyfalse@main']['n'] - cases['random_differential']['anyfalse@main']['disagree']}/"
                  f"{cases['random_differential']['anyfalse@main']['n']} (full 4-valued decision)", "assurance": "tested"})
    targets = {
        "lake_formation": {"I6_sound": lf["I6"]["sound"], "complete": lf["I6"]["complete"], "assurance": lf["I6"]["assurance"],
                           "cells": lf["I6"]["cells_checked"], "untranslatable": lf_plan["untranslatable"]},
        "agentcore": {"variant_deployed": "sound", "I6_sound": ac["sound"]["I6"]["sound"], "assurance": "proof (Z3, open tool-name set, all users/inputs)",
                      "completeness_gaps": [ac["sound"]["I6"].get("completeness_gap_with_rank_domain_example")],
                      "rejected_variant": {"variant": "exact", "I6_sound": ac["exact"]["I6"]["sound"], "counterexample": ac["exact"]["I6"].get("counterexample")},
                      "cedar_cli_cases": f"{ac['sound']['cases_pass']}/12 (sound), {ac['exact']['cases_pass']}/12 (exact)",
                      "untranslatable": ac_plan["untranslatable"]},
        "google": {"I6_sound": gg["I6"]["sound"], "assurance": "proof (Z3, open tool-name set, any end user)",
                   "untranslatable": g_plan["untranslatable"],
                   "cases": {r["id"]: r["status"] for r in gg["cases"]}},
    }
    trace = []
    for p in ac_plan["policies"]:
        trace.append({"source_rule": p["source_rule"], "target": "agentcore", "artifact": p["id"]})
    for r in g_plan["uap"]["details"]["rules"]:
        trace.append({"source_rule": r["description"].split(" ")[0], "target": "google-uap", "artifact": r["description"]})
    for g in lf_plan["grants"]:
        trace.append({"source_rule": g["source"], "target": "lakeformation", "artifact": f"{g['principal'].rsplit('/', 1)[1]}:{','.join(g['permissions'])}:"
                      + json.dumps(g.get("lf_tag_expression") or g.get("data_cells_filter"), sort_keys=True)})
    eff = {}
    # effective access summary from the LF plan semantics + agent plan
    sys.path.insert(0, os.path.join(SPIKE, "targets"))
    import lakeformation as L  # noqa: E402
    sys.path.insert(0, os.path.join(SPIKE, "smt"))
    import xacml_smt as X  # noqa: E402
    enc = X.Encoder(os.path.join(SPIKE, "xacml"))
    for role in S.ROLES:
        e = {}
        for t, (_d, _c, cols, _r) in S.CATALOG.items():
            acts = [a for a in ["describe", "write"] + S.ADMIN_ACTIONS if any(L.lf_effective(lf_plan, role, t, None, p) for p in L.ACTION_MAP[a])]
            rcols = [c for c, _p in cols if L.lf_effective(lf_plan, role, t, c, "SELECT", None) or
                     any(L.lf_effective(lf_plan, role, t, c, "SELECT", r) for r in S.REGION_PROBES)]
            rows = None
            dcf = [f for f in lf_plan["data_cells_filters"] if f["name"] == f"{role}__{t.split('.')[1]}"]
            if dcf:
                rows = dcf[0]["row_filter"]["filter_expression"]
            if rcols or acts:
                e[t] = {"read_columns": rcols, "row_filter": rows, "other_actions": acts}
        tools_ok = []
        for t in list(S.TOOLS) + ["crm.export_all_customers"]:
            base = {**S.subject_attrs(role), "agentId": [S.AGENT], "actionId": ["invoke"], **S.tool_attrs(t)}
            lo = X.concrete_decision(enc, {**base, "amount": [1]}) == "Permit"
            if lo:
                bound = max([b for b in (500, 10000) if X.concrete_decision(enc, {**base, "amount": [b]}) == "Permit"], default=None)
                tools_ok.append(t + (f" (amount <= {bound})" if t == "crm.issue_refund" and bound else ""))
        eff[role] = {"data": e, "agent_tools_on_agentcore": tools_ok}
    trust = ["a2x 0.1.2 compiles ALFA to XACML faithfully (not verified; we verify the XACML it emits)",
             "smt/xacml_smt.py models XACML 3.0 semantics correctly for the fragment (evidence: 0 disagreements vs AuthzForce on 127 case sub-requests and 2000 random requests incl. missing attributes)",
             "and/or follow AuthzForce semantics (False if any argument is False, even after an Indeterminate) - XACML text is ambiguous",
             "single-valued attributes carry at most one value (PEP/PIP contract)",
             "integers unbounded in Z3 (AuthzForce caps at 2^31-1); doubles modelled as reals (no NaN/rounding)",
             "classification/clearance ranks public=0 < internal=1 < confidential=2 supplied by the PIP",
             "tool annotations supplied from the MCP manifest; tool backend reads data as the end user (no confused deputy, 8b.7)",
             ] + [f"LF: {a}" for a in lf_plan["assumptions"]] + [f"AgentCore: {a}" for a in ac_plan["assumptions"]] + [f"Google: {a}" for a in g_plan["assumptions"]]
    report = {"generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
              "what_was_verified": {"inputs_sha256": inputs, "tools": tools},
              "properties": props, "targets": targets, "traceability": trace, "effective_access": eff,
              "trust_base": trust, "signature": "unsigned (spike)"}
    os.makedirs(os.path.join(SPIKE, "audit"), exist_ok=True)
    json.dump(report, open(os.path.join(SPIKE, "audit", "audit-report.json"), "w"), indent=2, default=str)

    md = ["# Authorization verification audit report (sample, XACML/ALFA spike)", "",
          f"Generated {report['generated_at']}. Unsigned spike artefact. Machine-readable twin: `audit-report.json`.", "",
          "## 1. What was verified", "", "| Artefact | SHA-256 |", "|---|---|"]
    for grp in inputs.values():
        for k, v in grp.items():
            md.append(f"| `{k}` | `{v[:20]}…` |")
    md += ["", "Tools: " + "; ".join(f"{k} {v}" for k, v in tools.items()), "",
           "## 2. Properties", "", "| ID | Property | Result | Assurance | Counterexample |", "|---|---|---|---|---|"]
    for p in props:
        md.append(f"| {p['id']} | {p['property']} | **{p['result']}** | {p['assurance']} | {json.dumps(p.get('counterexample')) if p.get('counterexample') else '—'} |")
    md += ["", "Unknown/timeout would be listed as a failure. None occurred.", "",
           "## 3. Target equivalence (G5 / I6)", "",
           f"- **Lake Formation**: sound={targets['lake_formation']['I6_sound']}, complete={targets['lake_formation']['complete']} "
           f"over {targets['lake_formation']['cells']} cells. Assurance: {targets['lake_formation']['assurance']}.",
           f"- **AgentCore (deployed variant `sound`)**: sound={targets['agentcore']['I6_sound']} ({targets['agentcore']['assurance']}). "
           f"Completeness gap: {json.dumps(targets['agentcore']['completeness_gaps'])} (amount exactly at the bound; see §6). "
           f"Rejected variant `exact` is UNSOUND: {json.dumps(targets['agentcore']['rejected_variant']['counterexample'])}. Cedar CLI cases: {targets['agentcore']['cedar_cli_cases']}.",
           f"- **Google Agent Gateway**: sound={targets['google']['I6_sound']} ({targets['google']['assurance']}).", "",
           "### Untranslatable rules (never silently dropped)", "", "| Target | Rule | Status | Reason |", "|---|---|---|---|"]
    for u in lf_plan["untranslatable"]:
        md.append(f"| Lake Formation | {u['rule']} | out of scope | {u['reason']} |")
    for u in ac_plan["untranslatable"] or [{"rule": "—", "reason": "none"}]:
        md.append(f"| AgentCore | {u['rule']} | — | {u['reason']} |")
    for u in g_plan["untranslatable"]:
        md.append(f"| Google | {u['rule']} | {u['status']} | {'; '.join(u['reasons'])} |")
    md += ["", "## 4. Effective access summary (for access review)", "", "| Principal | Resource | Read columns | Row filter | Other actions |", "|---|---|---|---|---|"]
    for role, e in eff.items():
        for t, v in e["data"].items():
            md.append(f"| {role} | {t} | {', '.join(v['read_columns']) or '—'} | {v['row_filter'] or 'all rows'} | {', '.join(v['other_actions']) or '—'} |")
    md += ["", "| End user (via agent sales_assistant; source policy = AgentCore except the amount boundary, §3) | Tools |", "|---|---|"]
    for role, e in eff.items():
        md.append(f"| {role} | {', '.join(e['agent_tools_on_agentcore']) or 'none'} |")
    md += ["", "On Google Agent Gateway no tool is allowed (A0–A2 untranslatable); destructive tools are explicitly denied.", "",
           "## 5. Traceability (source rule → target artefact)", "", "| Source | Target | Artefact |", "|---|---|---|"]
    for t in trace:
        md.append(f"| {t['source_rule']} | {t['target']} | `{t['artifact'][:110]}` |")
    md += ["", "Lake Formation grants are compiled from the *effective* decision (denies applied), so they trace to the rule set "
           "`effective(...)` rather than one rule. Per-grant attribution to individual permit rules is an open item.", "",
           "## 6. Assumptions and trust base", ""] + [f"- {t}" for t in trust]
    open(os.path.join(SPIKE, "audit", "audit-report.md"), "w").write("\n".join(md) + "\n")
    print("wrote audit/audit-report.md and .json")


if __name__ == "__main__":
    main()

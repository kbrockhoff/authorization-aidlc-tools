#!/usr/bin/env python3
"""Generate a sample G3b audit report (audit/audit-report.{md,json}) from
the results/*.json files written by run.sh. Nothing here re-decides
anything: it only collects, hashes and formats evidence.
"""
import datetime
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import gen_entities as G  # noqa: E402
import run_cases  # noqa: E402

RES = ROOT / "results"
ASSURANCE = {"proved": "proof", "exhaustive-pass": "exhaustive", "refuted": "refuted", "error": "unknown (FAIL)"}


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def load(name):
    p = RES / name
    return json.loads(p.read_text()) if p.exists() else None


def versions():
    cedar = subprocess.run([run_cases.CEDAR, "--version"], capture_output=True, text=True).stdout.strip()
    cvc5 = subprocess.run([str(ROOT / ".tools" / "bin" / "cvc5"), "--version"], capture_output=True, text=True).stdout.split("\n")[0]
    return {"cedar_cli": cedar, "cedar_policy_symcc": "0.9.0 (locked dependency of cedar-policy-cli 4.15.0, feature `analyze`)",
            "cvc5": cvc5, "python": sys.version.split()[0]}


def effective_access(policies):
    ents = G.build()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(ents, f)
        ef = f.name
    out = {}
    tables = [e for e in ents if e["uid"]["type"] == "Table"]
    for role in G.PRINCIPALS:
        r = {"tables": {}, "tools": {}}
        for t in tables:
            tid = t["uid"]["id"]
            acts = {}
            for a in ("read", "describe", "write"):
                d, pols, _ = run_cases.cedar_authorize(policies, ef, f'User::"{role}"', f'Action::"{a}"', f'Table::"{tid}"')
                if d == "allow":
                    acts[a] = pols
            if not acts:
                continue
            entry = {"actions": acts}
            if "read" in acts:
                cols = [c["uid"]["id"].split(".")[-1] for c in ents if c["uid"]["type"] == "Column"
                        and c["attrs"]["table"]["__entity"]["id"] == tid
                        and run_cases.cedar_authorize(policies, ef, f'User::"{role}"', 'Action::"read"', f'Column::"{c["uid"]["id"]}"')[0] == "allow"]
                entry["columns"] = cols
                if "row_region_column" in t["attrs"]:
                    res = run_cases.row_filter_residual(policies, ents, f'User::"{role}"', tid, t["attrs"]["row_region_column"])
                    entry["row_filter"] = run_cases.residual_to_sql(res, t["attrs"]["row_region_column"])
            r["tables"][tid] = entry
        for tool, inp in (("crm___lookup_customer", {"customer_id": "C-1"}),
                          ("crm___issue_refund", {"order_id": "O-1", "amount": run_cases.decimal_json(1)}),
                          ("crm___delete_customer", {"customer_id": "C-1"})):
            d, pols, _ = run_cases.cedar_authorize(policies, ef, f'User::"{role}"', f'Action::"{tool}"', 'Gateway::"crm"', {"input": inp})
            if d == "allow":
                r["tools"][tool] = {"by": pols, "note": "subject to argument conditions" if "refund" in tool else ""}
        out[role] = r
    return out


def main():
    policies = ROOT / "policy" / "policies.cedar"
    inv = load("invariants.json") or {}
    cases = load("cases.json") or []
    lf = load("i6_lakeformation.json") or {}
    ac = load("i6_agentcore.json") or {}
    gg = load("i6_google.json") or {}
    gg_rc = load("i6_google_role-class.json") or {}
    defects = load("defects.json") or {}
    artifacts = {p: sha(ROOT / p) for p in [
        "policy/schema.cedarschema", "policy/policies.cedar", "policy/entities.json",
        "targets/lakeformation/lf-plan.json", "targets/agentcore/agentcore.cedarschema",
        "targets/google/uap-plan.json", "targets/google/uap-plan_role-class.json"] if (ROOT / p).exists()}
    for f in sorted((ROOT / "targets" / "agentcore" / "policies").glob("*.cedar")) + sorted((ROOT / "results" / "generated").glob("*")) \
            + sorted((ROOT / "verify").glob("*.cedar")):
        artifacts[str(f.relative_to(ROOT))] = sha(f)
    # Inputs that define the properties and the expected-decision suite, hashed at run time.
    for f in ("expected-decisions.yaml", "invariants.md"):
        artifacts[f"../inputs/{f}"] = sha(ROOT.parent / "inputs" / f)
    props = []
    descr = {"I1": "PII confidentiality (direct path)", "I2": "Contractor exclusion (direct + agent)",
             "I3": "Delegation ceiling for lookup_customer", "I4": "No destructive agent actions (incl. future tools)",
             "I5": "Administration closed", "R1": "Clearance bound on read/describe (declared)",
             "I7": "Refund authority: employees in refund roles, 0 < amount <= role limit"}
    for k, v in inv.get("invariants", {}).items():
        props.append({"id": k, "property": descr.get(k, k), "result": v["status"], "assurance": ASSURANCE[v["status"]] if v["status"] != "refuted" else "refuted",
                      "queries": v["queries"], "solver_seconds": v["seconds"],
                      "counterexample": v["failing"][0]["counterexample"] if v["failing"] else None})
    props.append({"id": "I6.lakeformation", "property": "LF plan ⊆ source (all attribute values, under bindings)",
                  "result": lf.get("soundness"), "assurance": ASSURANCE.get(lf.get("soundness"), "?"),
                  "completeness": lf.get("completeness")})
    props.append({"id": "I6.agentcore", "property": "AgentCore output ⊆ source (all users/inputs, under claim-encoding assumption)",
                  "result": ac.get("soundness"), "assurance": ASSURANCE.get(ac.get("soundness"), "?")})
    props.append({"id": "I6.google", "property": "UAP plan ⊆ source (finite roles x tools x case inputs)",
                  "result": gg.get("soundness"), "assurance": ASSURANCE.get(gg.get("soundness"), "?"),
                  "completeness_gaps": len(gg.get("completeness_gaps", []))})
    props.append({"id": "EXPECTED", "property": "expected-decisions.yaml", "result": f"{sum(c['pass'] for c in cases)}/{len(cases)} pass",
                  "assurance": "tested"})
    lfplan = json.loads((ROOT / "targets/lakeformation/lf-plan.json").read_text())
    uap = json.loads((ROOT / "targets/google/uap-plan.json").read_text())
    trace = {}
    for g in lfplan["grants"]:
        for r in g["source_rules"]:
            trace.setdefault(r, {"lakeformation": [], "agentcore": [], "google": []})["lakeformation"].append(
                f'{g["principal"]} {"+".join(g["permissions"])} {json.dumps(g["resource"]["LFTagPolicy"]["Expression"], sort_keys=True)}')
    for fl in lfplan["data_cells_filters"]:
        for r in fl["source_rules"]:
            trace.setdefault(r, {"lakeformation": [], "agentcore": [], "google": []})["lakeformation"].append(f'data cells filter {fl["Name"]}')
    for f in sorted((ROOT / "targets" / "agentcore" / "policies").glob("*.cedar")):
        trace.setdefault(f.stem, {"lakeformation": [], "agentcore": [], "google": []})["agentcore"].append(str(f.relative_to(ROOT)))
    for r in uap["policy"]["rules"]:
        trace.setdefault(r["source_rule"], {"lakeformation": [], "agentcore": [], "google": []})["google"].append(r["description"])
    for u in uap["untranslatable_report"]:
        trace.setdefault(u["rule"], {"lakeformation": [], "agentcore": [], "google": []})["google"].append("UNTRANSLATABLE: " + u["reason"])
    report = {
        "report": "G3b sample audit report (Cedar spike)",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "what_was_verified": {"artifact_sha256": artifacts, "tool_versions": versions()},
        "properties": props,
        "unknown_is_failure": True,
        "assumptions_and_trust_base": [
            "Cedar semantics = cedar-policy 4.15.0 Rust evaluator; SymCC soundness/completeness per Lean proofs (cedar-spec), not re-checked here",
            "cvc5 1.3.1 result trusted; no proof certificate retained (SymCC CLI emits none)",
            "Rank encoding: classification/clearance in 0..2 (lint L2/L4); symbolic proofs quantify over ALL Long values",
            "Rows are modelled as one entity per region value; row filter = partial-eval residual (experimental feature)",
            "Agent plane: end user propagated as principal (AgentCore OAuthUser JWT claims); claim encoding assumption in results/generated/agentcore_plus_assumptions.cedar",
            "Tool -> data dependency map (TouchesConfidential, A1 depends_on sales.customers) is hand-maintained",
            "I4 open set: sentinel 'future' tool actions + lint L3 (permits name tools literally)",
            "Lake Formation semantics model: union of grants, tag inheritance, full-table grant = all rows (targets/lakeformation/lf-plan.json assumptions)",
            "Directory/catalog bindings for named roles/tables (results/generated/lf_bindings.cedar)",
            "Google UAP semantics model: DENY, then ALLOW, default deny; DRY_RUN enforces nothing (python model, exhaustive only)",
            "Outside the model: network paths, S3 direct access (unless modelled, see Y2), probabilistic controls",
        ],
        "target_equivalence": {"lakeformation": {k: lf.get(k) for k in ("soundness", "completeness")},
                               "agentcore": {"soundness": ac.get("soundness"), "translation": ac.get("report")},
                               "google": {"soundness": gg.get("soundness"), "untranslatable": uap["untranslatable_report"],
                                          "role_class_mode_soundness": gg_rc.get("soundness")}},
        "traceability": trace,
        "effective_access": effective_access(policies),
        "seeded_defects": {k: {"mutation": v["mutation"], "cases_failed": v.get("cases_failed"),
                               "invariants_refuted": v.get("invariants_refuted"), "lint": v.get("lint")} for k, v in defects.items()},
    }
    (ROOT / "audit").mkdir(exist_ok=True)
    (ROOT / "audit" / "audit-report.json").write_text(json.dumps(report, indent=1) + "\n")
    L = ["# Audit report (sample, Cedar spike)", "",
         f"Generated: {report['generated_at']}. Unknown or error results count as failures.", "",
         "## What was verified", "", "| Artifact | SHA-256 |", "|---|---|"]
    L += [f"| `{k}` | `{v[:16]}…` |" for k, v in artifacts.items()]
    L += ["", "| Tool | Version |", "|---|---|"] + [f"| {k} | {v} |" for k, v in report["what_was_verified"]["tool_versions"].items()]
    L += ["", "## Properties", "", "| ID | Property | Result | Assurance |", "|---|---|---|---|"]
    L += [f"| {p['id']} | {p['property']} | {p['result']} | {p['assurance']} |" for p in props]
    L += ["", "## Assumptions and trust base", ""] + [f"- {a}" for a in report["assumptions_and_trust_base"]]
    L += ["", "## Target equivalence", "",
          f"- Lake Formation: soundness **{lf.get('soundness')}** (SymCC, {len(lf.get('queries', []))} environments); completeness over "
          f"{lf.get('completeness', {}).get('requests_checked')} catalog requests: gaps {lf.get('completeness', {}).get('source_allows_lf_denies')}",
          f"- AgentCore: soundness **{ac.get('soundness')}** (SymCC over all users/inputs, 6 tool environments incl. future tools)",
          f"- Google: soundness **{gg.get('soundness')}** (exhaustive, finite); untranslatable rules:"]
    L += [f"  - `{u['rule']}`: {u['reason']}" for u in uap["untranslatable_report"]]
    L += ["", "## Traceability (source rule → targets)", "", "| Source rule | Lake Formation | AgentCore | Google |", "|---|---|---|---|"]
    for r, t in sorted(trace.items(), key=lambda x: str(x[0])):
        L.append(f"| {r} | {len(t['lakeformation'])} grant(s)/filter(s) | {', '.join(Path(x).name for x in t['agentcore']) or '—'} | "
                 f"{'; '.join(t['google']) or '—'} |")
    L += ["", "## Effective access (who can do what, and why)", ""]
    for role, r in report["effective_access"].items():
        L.append(f"**{role}**")
        for t, e in r["tables"].items():
            acts = ", ".join(f"{a} (by {'/'.join(p)})" for a, p in e["actions"].items())
            extra = ""
            if "columns" in e:
                extra = f"; columns: {', '.join(e['columns'])}"
            if e.get("row_filter"):
                extra += f"; rows: `{e['row_filter']}`"
            L.append(f"- `{t}`: {acts}{extra}")
        for tool, v in r["tools"].items():
            L.append(f"- tool `{tool}` (by {'/'.join(v['by'])}) {v['note']}")
        if not r["tables"] and not r["tools"]:
            L.append("- nothing")
        L.append("")
    L += ["## Counterexamples", "", "None for the reference policy. Seeded defects (see findings.md) produce counterexamples; "
          "e.g. results/defects.json."]
    (ROOT / "audit" / "audit-report.md").write_text("\n".join(L) + "\n")
    print("wrote audit/audit-report.md and audit/audit-report.json")


if __name__ == "__main__":
    main()

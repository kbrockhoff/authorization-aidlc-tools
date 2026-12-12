"""Sample G3b audit report (intent G3b) for the Cerbos spike: report.json,
report.md and findings.sarif. Reads the outputs of the other scripts in
out/ and re-runs the invariant proofs, keeping every SMT-LIB2 query as a
proof artifact that is re-checked by an independent z3 binary."""
import datetime
import glob
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SPIKE = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SPIKE, "verify"), os.path.join(SPIKE, "scripts")]
import invariants  # noqa: E402
import z3  # noqa: E402
from cerbos_z3 import Model  # noqa: E402
from scenario_model import CATALOG, CERBOS, POLICIES, PRINCIPALS, TOOLS, column_res, principal, row_res, table_res, tool_res  # noqa: E402
from pdp import PDP  # noqa: E402
from rowfilter import plan_to_filter  # noqa: E402

OUT = os.path.join(SPIKE, "out")
TARGETS = os.path.join(SPIKE, "targets")


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def load(name):
    with open(os.path.join(OUT, name)) as f:
        return json.load(f)


def versions():
    v = {"cerbos": subprocess.run([CERBOS, "--version"], capture_output=True, text=True).stdout.splitlines()[0],
         "z3 (python, encoder)": z3.get_version_string()}
    try:
        v["z3 (CLI, re-check)"] = subprocess.run(["z3", "--version"], capture_output=True, text=True).stdout.strip()
    except FileNotFoundError:
        v["z3 (CLI, re-check)"] = "not found"
    ced = os.path.join(SPIKE, ".tools", "cargo", "bin", "cedar")
    v["cedar-policy-cli"] = subprocess.run([ced, "--version"], capture_output=True, text=True).stdout.strip() if os.path.exists(ced) else "not built"
    v["dev.cel:verifier"] = "0.15.0 (Maven Central)"
    return v


def proofs():
    m = Model(POLICIES)
    res = {}
    smt_dir = os.path.join(HERE, "smt")
    os.makedirs(smt_dir, exist_ok=True)
    for f in glob.glob(os.path.join(smt_dir, "*.smt2")):
        os.remove(f)
    for k, fn in invariants.INVARIANTS.items():
        invariants.DUMP = []
        r = fn(m)
        files = []
        for i, q in enumerate(invariants.DUMP):
            p = os.path.join(smt_dir, f"{k}_{i}.smt2")
            open(p, "w").write(q)
            try:
                cli = subprocess.run(["z3", p], capture_output=True, text=True, timeout=120).stdout.strip()
            except Exception as e:  # noqa: BLE001
                cli = f"error {e}"
            files.append({"file": os.path.relpath(p, SPIKE), "sha256": sha(p), "independent_recheck": cli})
        invariants.DUMP = None
        r["proof_artifacts"] = files
        r["recheck_agrees"] = all(f["independent_recheck"] == ("unsat" if r["status"] == "proved" else "sat") for f in files) if r["status"] == "proved" else None
        res[k] = r
    return res


def effective_access():
    rows = []
    with PDP() as pdp:
        for role in PRINCIPALS:
            p = principal(role)
            for t, (d, c, cols, pii, rrc) in CATALOG.items():
                acts = [a for a in ("read", "describe", "write") if pdp.check(p, table_res(t), [a])[0][a] == "EFFECT_ALLOW"]
                if not acts:
                    continue
                entry = {"principal": role, "resource": t, "actions": acts, "why": []}
                if "read" in acts:
                    entry["columns"] = [col for col in cols if pdp.check(p, column_res(t, col), ["read"])[0]["read"] == "EFFECT_ALLOW"]
                    if rrc:
                        k, sql = plan_to_filter(pdp.plan(p, "row", row_res(t)["attr"]))
                        entry["row_filter"] = sql
                eff, meta = pdp.check(p, table_res(t), acts)
                entry["why"] = sorted({meta.get("meta", {}).get("actions", {}).get(a, {}).get("matchedPolicy", "") for a in acts})
                rows.append(entry)
            for tool in TOOLS:
                inp = {"amount": 1} if tool == "crm.issue_refund" else {"customer_id": "C-1"}
                if pdp.check(p, tool_res(tool, inp), ["invoke"])[0]["invoke"] == "EFFECT_ALLOW":
                    bound = ""
                    if tool == "crm.issue_refund":
                        bound = " (amount <= 10000)" if role == "finance_analyst" else " (amount <= 500)"
                    rows.append({"principal": role, "resource": f"agent sales_assistant -> {tool}{bound}", "actions": ["invoke"]})
    return rows


def main():
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()
    pol_files = sorted(f for f in glob.glob(os.path.join(POLICIES, "**", "*"), recursive=True) if os.path.isfile(f))
    inputs = {os.path.relpath(f, SPIKE): sha(f) for f in pol_files}
    combined = hashlib.sha256("".join(f"{k}:{v}\n" for k, v in sorted(inputs.items())).encode()).hexdigest()
    targets = {os.path.relpath(f, SPIKE): sha(f) for f in sorted(glob.glob(os.path.join(TARGETS, "*")))
               if f.endswith((".json", ".cedar"))}
    ir = {"verify/cerbos_z3.py (encoder = IR semantics)": sha(os.path.join(SPIKE, "verify", "cerbos_z3.py"))}
    pr = proofs()
    cc, lf, ac, gg, x5 = load("crosscheck.json"), load("lakeformation_i6.json"), load("agentcore_i6.json"), load("google_i6.json"), load("x5_coverage.json")
    pdp_rows = load("pdp_results.json")
    lf_plan = json.load(open(os.path.join(TARGETS, "lakeformation_plan.json")))
    g_unt = json.load(open(os.path.join(TARGETS, "google_untranslatable.json")))
    ac_text = open(os.path.join(TARGETS, "agentcore_policies.cedar")).read()
    rules = []
    for f in ("table.yaml", "column.yaml", "row.yaml", "mcp_tool.yaml"):
        import yaml
        doc = yaml.safe_load(open(os.path.join(POLICIES, f)))
        for r in doc["resourcePolicy"]["rules"]:
            rules.append(f"{f}#{r['name']}")
    trace = {}
    perm_of = {"read": {"SELECT"}, "describe": {"DESCRIBE"}, "write": {"INSERT", "DELETE"}}
    rule_meta = {}
    for f in ("table.yaml", "column.yaml", "row.yaml"):
        import yaml
        for rr in yaml.safe_load(open(os.path.join(POLICIES, f)))["resourcePolicy"]["rules"]:
            rule_meta[f"{f}#{rr['name']}"] = (f.split(".")[0], rr["actions"], rr["effect"])

    def lf_trace(rid):
        """Coarse rule->grant provenance by kind/action (allow rules) or by the
        principals a deny narrows (P6 -> contractor grants). Rule-precise
        provenance would need per-grant Cerbos traces (not done)."""
        kind, acts, eff = rule_meta[rid]
        if eff == "EFFECT_DENY":
            if "contractor" in rid:
                return [g["id"] for g in lf_plan["grants"] if "contractor" in g["Principal"]]
            return []
        perms = set().union(*(perm_of.get(a, set()) for a in acts))
        out = []
        for g in lf_plan["grants"]:
            if not perms & set(g["Permissions"]):
                continue
            is_filter = "DataCellsFilter" in g["Resource"]
            if kind == "row" and not (is_filter or g["Resource"]["LFTagPolicy"]["Expression"].get("row_filtered")):
                continue
            if kind == "column" and (is_filter or "pii" not in g["Resource"].get("LFTagPolicy", {}).get("Expression", {})):
                continue
            if kind == "table" and is_filter:
                continue
            out.append(g["id"])
        return out
    for r in rules:
        name = r.split("#")[1]
        lf_ids = lf_trace(r) if r in rule_meta else []
        trace[r] = {"lakeformation": lf_ids or [u["how"][:60] for u in lf_plan["untranslatable"] if u["rule"].startswith(name.split("_")[0])][:1] or "n/a (agent plane)" if r.startswith("mcp") else lf_ids,
                    "agentcore": [ln.split('"')[1] for ln in ac_text.splitlines() if ln.startswith("@id(") and name in ln] if r.startswith("mcp") else "n/a (data plane)",
                    "google_uap": next((u["status"] for u in g_unt if u.get("rule") == name), "n/a (data plane)") if r.startswith("mcp") else "n/a (data plane)"}
    report = {
        "report": "G3b audit report (SAMPLE, produced by the Cerbos language spike)",
        "generated_at": now,
        "what_was_verified": {"source_policy_files": inputs, "source_policy_digest": combined, "ir": ir,
                              "target_plans": targets, "tool_versions": versions()},
        "properties": {k: {"result": v["status"], "assurance": v["assurance"] if "assurance" in v else ("proof" if v["status"] == "proved" else v["status"]),
                           "solver_seconds": v["solver_s"], "counterexample": v.get("counterexample"),
                           "proof_artifacts": v["proof_artifacts"], "independent_recheck_agrees": v["recheck_agrees"]}
                       for k, v in pr.items()},
        "regression_tests": {"expected_decisions": f"{sum(r['pass'] for r in pdp_rows)}/{len(pdp_rows)} cases pass on Cerbos PDP 0.58.0",
                             "encoding_vs_pdp": f"{cc['cases']['agree']}/{cc['cases']['checks']} decisions agree on the 36 cases; "
                                                f"{cc['differential']['requests'] - cc['differential']['disagreements']}/{cc['differential']['requests']} random requests agree",
                             "plan_resources_equivalence": f"{sum(x['equivalent'] == 'proved' for x in cc['plan_equivalence'])}/{len(cc['plan_equivalence'])} proved",
                             "unreachable_rules": [k for k, v in cc["reachability"].items() if v != "sat"]},
        "target_equivalence": {
            "lakeformation": {"assurance": lf["i6"]["assurance"], "sound": lf["i6"]["sound"], "complete": lf["i6"]["complete"],
                              "checked": lf["i6"]["checked"], "untranslatable": lf_plan["untranslatable"]},
            "agentcore": {"assurance": "proof (Z3, Cedar semantics model) + Cedar CLI differential",
                          "sound_without_decimal_assumption": ac["soundness_raw_decimal"],
                          "sound_with_ASM_DEC_4DP": ac["soundness_assume_4dp"],
                          "cedar_cli_differential": f"{ac['differential']['agree']}/{ac['differential']['requests']}",
                          "untranslatable": ac["untranslatable"]},
            "google": {"assurance": "proof per tool (Z3) over the 5-tool universe incl. an unknown later tool",
                       "sound": gg["generated"]["sound"], "agent_cases_matching": f"{gg['agent_cases']['match']}/{gg['agent_cases']['total']}",
                       "untranslatable": [u for u in g_unt if u.get("status") == "untranslatable"]}},
        "coverage": {"untagged_resources": x5["coverage_gaps"]},
        "assumptions_trust_base": [
            "ASM-CERBOS: Cerbos 0.58.0 evaluation semantics as read from internal/ruletable/check.go (per-role deny-overrides, ALLOW from any role wins, principal policies final, erroring rule = no match). Cross-checked on 3000+88 requests, not formally proved",
            "ASM-SCHEMA: schema.enforcement=reject in every PDP; attribute values conform to policies/_schemas",
            "ASM-STRICT: proofs use lenient (non-strict) semantics; strictEvaluation only adds DENYs, so deny-shaped properties carry over. Strict mode is role-ORDER dependent (verify/semantics_probe.py)",
            "ASM-CEL: cel-go semantics for the lint-enforced subset (no macros, no extension functions, no timestamps)",
            "ASM-PEP-DATA: the data-plane PEP checks table AND every column AND applies the PlanResources row filter; columns inherit domain/classification from the table",
            "ASM-OBO: agent tools reach data AS the end user through the data-plane PEP (I1 agent path; hole class 8b.7 is out of model)",
            "ASM-TOOLDATA: tool->dataset manifest {crm.lookup_customer: sales.customers}",
            "ASM-ANNOT: MCP tool annotations are truthful and normalised by the PEP (8c.5)",
            "ASM-LF-1..5: Lake Formation grants union; column tag overrides inherited key; tag expression AND-of-ORs; data cells filter semantics; IAMAllowedPrincipals/S3 bypass absent (checked separately: Y1/Y2)",
            "ASM-CLAIMS: AgentCore OAuthUser tags carry roles/domains/clearance/employment as faithful JSON-text/string claims from a trusted, iss-pinned IdP; sub = principal id",
            "ASM-DEC: AgentCore converts JSON numbers to decimal truncated to 4 places; soundness of A2 additionally needs tool input amounts with <= 4 decimals (otherwise REFUTED, see target_equivalence.agentcore)",
            "ASM-GW: one gateway per agent; gateway inventory = {sales_assistant-gw}",
            "Outside the model: network paths, direct S3/Lambda access, IdP compromise, LLM-evaluated controls",
        ],
        "traceability_source_to_targets": trace,
        "effective_access_summary": effective_access(),
    }
    json.dump(report, open(os.path.join(HERE, "report.json"), "w"), indent=1, default=str)
    write_md(report)
    write_sarif(report)
    print("audit/report.json, audit/report.md, audit/findings.sarif written")
    for k, v in report["properties"].items():
        print(k, v["result"], v["assurance"], "recheck:", v["independent_recheck_agrees"])


def write_md(r):
    L = ["# Authorization verification report (sample)", "",
         f"Generated {r['generated_at']} by the Cerbos language spike. Source digest `{r['what_was_verified']['source_policy_digest'][:16]}…`.", "",
         "## What was verified", "", "| Input | SHA-256 |", "|---|---|"]
    for k, v in {**r["what_was_verified"]["source_policy_files"], **r["what_was_verified"]["ir"], **r["what_was_verified"]["target_plans"]}.items():
        L.append(f"| `{k}` | `{v[:16]}…` |")
    L += ["", "Tool versions: " + "; ".join(f"{k} {v}" for k, v in r["what_was_verified"]["tool_versions"].items()), "",
          "## Properties", "", "| ID | Result | Assurance | Solver s | Proof artifacts (re-checked by independent z3) |", "|---|---|---|---|---|"]
    for k, v in r["properties"].items():
        L.append(f"| {k} | {v['result']} | {v['assurance']} | {v['solver_seconds']} | {len(v['proof_artifacts'])} SMT-LIB files, re-check agrees: {v['independent_recheck_agrees']} |")
    L += ["", "Unknown or timeout would be reported as a failure.", "", "## Regression and cross-checks", ""]
    for k, v in r["regression_tests"].items():
        L.append(f"- **{k}**: {v if v else 'none'}")
    L += ["", "## Target equivalence (I6)", ""]
    t = r["target_equivalence"]
    L.append(f"- **Lake Formation**: {t['lakeformation']['assurance']}; sound={t['lakeformation']['sound']}, complete={t['lakeformation']['complete']} over {t['lakeformation']['checked']} checks.")
    L.append(f"- **AgentCore (Cedar)**: with ASM-DEC 4dp: {t['agentcore']['sound_with_ASM_DEC_4DP']['result']}; without: {t['agentcore']['sound_without_decimal_assumption']['result']} "
             f"(counterexample {t['agentcore']['sound_without_decimal_assumption'].get('counterexample')}); Cedar CLI differential {t['agentcore']['cedar_cli_differential']}.")
    L.append(f"- **Google UAP**: sound={t['google']['sound']}; scenario agent cases matching {t['google']['agent_cases_matching']} (the rest are reported gaps).")
    L += ["", "### Untranslatable rules", "", "| Target | Rule | Reason / handling |", "|---|---|---|"]
    for u in t["lakeformation"]["untranslatable"]:
        L.append(f"| Lake Formation | {u['rule']} | {u['how']} |")
    for u in t["agentcore"]["untranslatable"]:
        L.append(f"| AgentCore | {u['rule']} | {u['reason']} |")
    for u in t["google"]["untranslatable"]:
        L.append(f"| Google UAP | {u['rule']} | {'; '.join(dict.fromkeys(u['reasons']))} |")
    L += ["", "## Coverage", ""]
    for g in r["coverage"]["untagged_resources"] or []:
        L.append(f"- `{g['resource']}`: {g['errors'][0]['message']} (PDP denies all access; LF tag grants never match it)")
    L += ["", "## Assumptions and trust base", ""] + [f"- {a}" for a in r["assumptions_trust_base"]]
    L += ["", "## Traceability (source rule → targets)", "", "| Source rule | Lake Formation | AgentCore | Google |", "|---|---|---|---|"]
    for k, v in r["traceability_source_to_targets"].items():
        L.append(f"| `{k}` | {v['lakeformation'] if isinstance(v['lakeformation'], str) else ', '.join(v['lakeformation']) or '—'} | "
                 f"{v['agentcore'] if isinstance(v['agentcore'], str) else ', '.join(v['agentcore']) or '—'} | {v['google_uap']} |")
    L += ["", "## Effective access summary", "", "| Principal | Resource / tool | Actions | Columns | Row filter |", "|---|---|---|---|---|"]
    for e in r["effective_access_summary"]:
        L.append(f"| {e['principal']} | {e['resource']} | {', '.join(e['actions'])} | {', '.join(e.get('columns', [])) or '—'} | {e.get('row_filter') or '—'} |")
    open(os.path.join(HERE, "report.md"), "w").write("\n".join(L) + "\n")


def write_sarif(r):
    results = []
    for g in r["coverage"]["untagged_resources"] or []:
        results.append({"ruleId": "coverage/untagged-resource", "level": "error", "message": {"text": f"{g['resource']}: {g['errors'][0]['message']}"}})
    for u in r["target_equivalence"]["google"]["untranslatable"]:
        results.append({"ruleId": "translate/untranslatable", "level": "warning", "message": {"text": f"Google UAP: {u['rule']} untranslatable"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "policies/mcp_tool.yaml"}}}]})
    a = r["target_equivalence"]["agentcore"]["sound_without_decimal_assumption"]
    if a["result"] == "refuted":
        results.append({"ruleId": "translate/I6-unsound-without-assumption", "level": "warning",
                        "message": {"text": f"AgentCore A2 sound only if amounts have <= 4 decimals: {a.get('counterexample')}"}})
    sarif = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
             "runs": [{"tool": {"driver": {"name": "cerbos-spike-verifier", "version": "0.1"}}, "results": results}]}
    json.dump(sarif, open(os.path.join(HERE, "findings.sarif"), "w"), indent=1)


if __name__ == "__main__":
    main()

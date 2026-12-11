"""Generate the sample G3b audit report (Markdown + JSON) from the outputs of
run_all.sh. Writes out/audit-report.{md,json}; `--sample` also copies them to
audit/sample-audit-report.{md,json}.

Every number in the report is read from out/*.json; nothing is hand-entered.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import spike  # noqa: E402

OUT = spike.OUT


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def ver(cmd: list[str]) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return (r.stdout or r.stderr).strip().splitlines()[0]
    except Exception as e:  # noqa: BLE001
        return f"unavailable ({e})"


def load(name):
    p = OUT / name
    return json.loads(p.read_text()) if p.exists() else None


def recheck_smt2() -> dict:
    """Independent re-run of every saved query with the z3 CLI binary."""
    res = {}
    for f in sorted((OUT / "smt").glob("*.smt2")):
        r = subprocess.run(["z3", str(f)], capture_output=True, text=True)
        res[f.name] = r.stdout.strip()
    return res


def main() -> int:
    import z3
    inv = load("invariants.json")
    cases = load("cases.json")
    cross = load("crosscheck.json")
    defects = load("defects.json")
    lf_plan, lf_i6 = load("lakeformation-plan.json"), load("lakeformation-i6.json")
    ac = load("agentcore/report.json")
    ac_ir = load("agentcore/ir.json")
    g_unt, g_i6 = load("google/untranslatable.json"), load("google/i6.json")
    smt_recheck = recheck_smt2()

    hashed = {str(p.relative_to(ROOT)): sha(p) for p in
              sorted((ROOT / "policy").glob("*.rego")) + [spike.CATALOG_FILE] + sorted((ROOT / "schema").glob("*.json"))
              + [ROOT / "capabilities" / "fragment-capabilities.json"] + sorted((ROOT / "lint" / "regal" / "rules").rglob("*.rego"))}
    generated = {str(p.relative_to(ROOT)): sha(p) for p in
                 [OUT / "lakeformation-plan.json", OUT / "agentcore" / "policies.cedar", OUT / "agentcore" / "ir.json",
                  OUT / "google" / "uap.json"] if p.exists()}

    props = []
    for r in inv["invariants"]:
        props.append({"id": r["invariant"], "claim": r["claim"], "input_model": r["mode"], "result": r["result"],
                      "assurance": "proof" if r["result"] in ("proved", "refuted") else "none",
                      "counterexample": r.get("counterexample"), "proof_artifact": r.get("smt2"),
                      "independent_recheck": smt_recheck.get(r.get("smt2", ""), "n/a")})
    report = {
        "report": "G3b audit report (SAMPLE from the OPA/Rego language spike; fictional organization)",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "what_was_verified": {"source_and_model_inputs_sha256": hashed, "generated_targets_sha256": generated,
                              "tools": {"opa": ver([str(spike.OPA), "version"]), "regal": ver([str(spike.REGAL), "version"]),
                                        "z3 (python, prover)": z3.get_version_string(), "z3 (CLI, re-check)": ver(["z3", "--version"]),
                                        "cedar": ver([str(ROOT / ".tools" / "cedar" / "bin" / "cedar"), "--version"]),
                                        "python": platform.python_version()},
                              "signed": False},
        "properties": props,
        "unknown_is_failure": True,
        "all_properties_proved": all(p["result"] == "proved" for p in props),
        "policy_findings": inv["observations"],
        "rule_hygiene": inv["hygiene"],
        "regression_tests": {"expected_decisions": f"{sum(c['pass'] for c in cases)}/{len(cases)}",
                             "assurance": "tested",
                             "encoder_vs_opa": {"cases": f"{sum(c['agree'] for c in cross['cases'])}/{len(cross['cases'])}",
                                                **{k: f"{v['agree']}/{v['n']}" for k, v in cross["random"].items()}}},
        "target_equivalence": {
            "lake_formation": {**{k: {kk: v[kk] for kk in ("sound", "complete", "checked_requests", "assurance", "unsound_count")} for k, v in lf_i6.items()},
                               "untranslatable": lf_plan["untranslatable"]},
            "agentcore_cedar": {"cedar_validate": ac["validate"]["exit"] == 0,
                                "agent_cases_on_cedar": f"{sum(c['pass'] for c in ac['cases'])}/{len(ac['cases'])}",
                                "i6": ac["i6"], "untranslatable": ac_ir["untranslatable"]},
            "google_uap": {**{k: {kk: v[kk] for kk in ("sound", "completeness_gaps", "agent_case_parity", "assurance")} for k, v in g_i6.items()},
                           "untranslatable": g_unt},
        },
        "traceability": {
            "lake_formation": [{"grant": (g["Resource"].get("LFTagPolicy") or g["Resource"].get("DataCellsFilter")),
                                "principal": g["Principal"]["DataLakePrincipalIdentifier"].split("/")[-1],
                                "permissions": g["Permissions"], "source_rules": g["source"]["rules"]} for g in lf_plan["grants"]],
            "agentcore": [{"tool": p["tool"], "roles": p["roles"], "source_rules": p["source"]} for p in ac_ir["permits"]]
            + [{"forbid": f["tool"], "source_rules": f["source"]} for f in ac_ir["forbids"]],
            "note": "LF rule attribution is heuristic (from residual shape); see findings.md",
        },
        "effective_access": effective_access(),
        "assumptions_and_trust_base": {
            "lake_formation": lf_plan["assumptions"], "agentcore": ac_ir["assumptions"],
            "google": json.loads((OUT / "google" / "i6.json").read_text()) and [
                "see out/google/untranslatable.json and targets/google_uap.py assumptions"],
            "verifier": [
                "OPA 1.23.2 is the reference evaluator for Rego semantics (no formal semantics exists)",
                "rego2smt models the analyzable subset only (smt/rego2smt.py docstring lists approximations); agreement with OPA is TESTED (36 cases + 2000 random inputs), not proved",
                "`columns` is encoded for one arbitrary element: assumes unique column names per table",
                "`row_ok` (P4) is not SMT-encoded; row filters are checked exhaustively via the LF simulator",
                "Input modes: 'schema' assumes the PEP validates input against schema/*.json; 'untyped' assumes nothing",
                "Tool data-dependency manifest (catalog tools.*.data) is declared, not derived",
                "Agent end-user attributes reach the PDP intact (token propagation); network paths and direct tool access are out of model",
            ],
        },
        "seeded_defects": {x: {"desc": d["desc"], "lint": [v["rule"] for v in d["lint_analyzable"]],
                               "failing_cases": [c["id"] for c in d["failing_cases"]],
                               "refuted": sorted({f"{r['invariant']}[{r['mode']}]" for r in d["invariants_refuted"]}),
                               "diff_gains": [g["package"] for g in d["diff_vs_reference"] if g.get("gains")],
                               "coverage": [c["table"] for c in d["coverage_findings"]]} for x, d in defects.items()},
    }
    (OUT / "audit-report.json").write_text(json.dumps(report, indent=1, default=str))
    (OUT / "audit-report.md").write_text(markdown(report))
    if "--sample" in sys.argv:
        shutil.copy(OUT / "audit-report.json", ROOT / "audit" / "sample-audit-report.json")
        shutil.copy(OUT / "audit-report.md", ROOT / "audit" / "sample-audit-report.md")
    print(f"wrote {OUT / 'audit-report.md'} ; all proved: {report['all_properties_proved']}; "
          f"smt re-check unsat: {sum(v == 'unsat' for v in smt_recheck.values())}/{len(smt_recheck)}")
    return 0


def effective_access() -> dict:
    cat = spike.CATALOG
    rows, tools = [], []
    with spike.opa_server() as opa:
        for pname, p in cat["principals"].items():
            for tn, t in cat["catalog"]["tables"].items():
                r = opa.data("authz/data_plane", {"principal": p, "action": "read", "resource": t})
                acts = [a for a in ("describe", "write") if opa.data("authz/data_plane", {"principal": p, "action": a, "resource": t}).get("allow")]
                if r.get("allow") or acts:
                    row = None
                    if r.get("allow") and t.get("row_region_column"):
                        row = spike.normalize_sql(opa.sql_filter("authz/data_plane/row_ok", {"principal": p, "action": "read", "resource": t}, ["input.row"])["result"]["query"])
                    rows.append({"principal": pname, "table": tn, "read_columns": sorted(r.get("columns", [])) if r.get("allow") else [],
                                 "row_filter": row, "other_actions": acts})
            for tool, meta in list(cat["tools"].items()):
                for amt in (None, 500, 10000):
                    a = opa.data("authz/agent", {"agent": {"id": spike.AGENT_ID}, "user": p, "tool": meta,
                                                 "args": {} if amt is None else {"amount": amt}}).get("allow")
                    if a:
                        tools.append({"on_behalf_of": pname, "tool": tool, "with_amount": amt})
    return {"data_plane": rows, "agent_plane_samples": tools,
            "note": "exhaustive over the catalog snapshot; agent rows sample amounts {absent, 500, 10000}"}


def markdown(r: dict) -> str:
    L = []
    w = L.append
    w("# Audit report: fine-grained authorization (SAMPLE)\n")
    w(f"Generated {r['generated_at']} by the OPA/Rego language spike. Fictional organization. **Not signed.**\n")
    w("## 1. What was verified\n")
    w("| Input | SHA-256 |\n|---|---|")
    for k, v in {**r["what_was_verified"]["source_and_model_inputs_sha256"], **r["what_was_verified"]["generated_targets_sha256"]}.items():
        w(f"| `{k}` | `{v[:16]}…` |")
    w("\n| Tool | Version |\n|---|---|")
    for k, v in r["what_was_verified"]["tools"].items():
        w(f"| {k} | {v} |")
    w("\n## 2. Properties\n")
    w("Unknown or timeout counts as a failure. `schema` = inputs valid against the JSON schemas; `untyped` = any JSON.\n")
    w("| ID | Claim | Input model | Result | Assurance | Re-check (z3 CLI) |\n|---|---|---|---|---|---|")
    for p in r["properties"]:
        w(f"| {p['id']} | {p['claim']} | {p['input_model']} | **{p['result']}** | {p['assurance']} | {p['independent_recheck']} |")
    w(f"\nAll properties proved: **{r['all_properties_proved']}**. Proof artifacts: SMT-LIB queries in `out/smt/` (unsat = proved). "
      "No solver proof certificates are kept.\n")
    w("### Policy findings (not required invariants)\n")
    for o in r["policy_findings"]:
        cx = f" Counterexample: `{json.dumps(o.get('counterexample'))}` (OPA replay: {o.get('replay')})" if o.get("counterexample") else ""
        w(f"- **{o['result']}**: {o['claim']} [{o['mode']}].{cx}")
    w("\n### Rule hygiene\n")
    for h in r["rule_hygiene"]:
        if "clause" in h:
            w(f"- `{h['rule']}` at {h['clause']}: reachable={h['reachable']}, redundant={h['redundant']}")
        else:
            w(f"- {h['rule']}: {h['result']}")
    w("\n## 3. Regression tests (assurance: tested)\n")
    t = r["regression_tests"]
    w(f"- Expected decisions: {t['expected_decisions']}")
    w(f"- Encoder agreement with OPA: {json.dumps(t['encoder_vs_opa'])}")
    w("\n## 4. Target equivalence (G5)\n")
    te = r["target_equivalence"]
    w("### Lake Formation / IAM\n")
    for k, v in te["lake_formation"].items():
        if k != "untranslatable":
            w(f"- {k}: sound={v['sound']} (violations {v['unsound_count']}), complete={v['complete']}; {v['checked_requests']} requests; {v['assurance']}")
    w(f"- Untranslatable: {te['lake_formation']['untranslatable'] or 'none'}")
    w("\n### AgentCore Policy (Cedar)\n")
    w(f"- `cedar validate` passed: {te['agentcore_cedar']['cedar_validate']}; agent cases on Cedar: {te['agentcore_cedar']['agent_cases_on_cedar']}")
    for m in te["agentcore_cedar"]["i6"]:
        w(f"- Platform model {m['platform_model']}: sound={m['sound']} {m['unsound_examples'][:1]}, complete={m['complete']} ({m['assurance']})")
    for u in te["agentcore_cedar"]["untranslatable"]:
        w(f"- Untranslatable/approximated: {u.get('rule', '')} {u.get('what', u)} - {u.get('why', '')}")
    w("\n### Google Agent Gateway (UAP)\n")
    for k, v in te["google_uap"].items():
        if k != "untranslatable":
            w(f"- {k}: sound={v['sound']}, completeness gaps={v['completeness_gaps']}, agent-case parity={v['agent_case_parity']}")
    w("\n| Source rule | Effect | Blocking literal | Why |\n|---|---|---|---|")
    for u in te["google_uap"]["untranslatable"]:
        for b in u["blocking_literals"]:
            w(f"| {u['source_rule']} | {u['effect']} | `{b['literal']}` | {b['why']} |")
    w("\n## 5. Traceability\n")
    w("| Target | Artifact | Principal / roles | Source rules |\n|---|---|---|---|")
    for g in r["traceability"]["lake_formation"]:
        art = g["grant"].get("Expression") if isinstance(g["grant"], dict) and "Expression" in g["grant"] else g["grant"]
        art_s = " AND ".join(f"{e['TagKey']} IN {e['TagValues']}" for e in art) if isinstance(art, list) else f"filter {art.get('Name')}"
        w(f"| LF {'/'.join(g['permissions'])} | {art_s} | {g['principal']} | {', '.join(g['source_rules'])} |")
    for a in r["traceability"]["agentcore"]:
        w(f"| AgentCore | {'forbid ' + a['forbid'] if 'forbid' in a else 'permit ' + a['tool']} | {', '.join(a.get('roles', ['*']))} | {', '.join(a['source_rules'])} |")
    w(f"\n_{r['traceability']['note']}_\n")
    w("## 6. Effective access (access-review view)\n")
    w("| Principal | Table | Readable columns | Row filter | Other |\n|---|---|---|---|---|")
    for x in r["effective_access"]["data_plane"]:
        w(f"| {x['principal']} | {x['table']} | {', '.join(x['read_columns']) or '-'} | {x['row_filter'] or 'all rows' if x['read_columns'] else '-'} | {', '.join(x['other_actions'])} |")
    w("\n| On behalf of | Tool | Sample amount allowed |\n|---|---|---|")
    for x in r["effective_access"]["agent_plane_samples"]:
        w(f"| {x['on_behalf_of']} | {x['tool']} | {x['with_amount'] if x['with_amount'] is not None else 'n/a'} |")
    w("\n## 7. Assumptions and trust base\n")
    for k, v in r["assumptions_and_trust_base"].items():
        w(f"**{k}**\n")
        for a in v:
            w(f"- {a}")
        w("")
    w("## 8. Seeded-defect regression (spike only)\n")
    w("| Defect | Lint | Failing cases | Refuted invariants | Diff gains | Coverage |\n|---|---|---|---|---|---|")
    for x, d in r["seeded_defects"].items():
        w(f"| {x} | {', '.join(d['lint']) or '-'} | {', '.join(d['failing_cases']) or '-'} | {', '.join(d['refuted']) or '-'} | {', '.join(d['diff_gains']) or '-'} | {', '.join(d['coverage']) or '-'} |")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    sys.exit(main())

"""Apply each seeded defect X1-X6 to a copy of the policy and run every
detector: analyzable-subset lint (Regal custom rules), opa check with the
fragment capabilities, the 36 expected-decision cases (test), SMT invariants
(proof, with OPA-replayed counterexamples), SMT access diff vs. the reference
(G6), and the catalog coverage check. Writes out/defects.json."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(ROOT / "smt"))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "defects"))
import coverage as cov  # noqa: E402
import diff as smtdiff  # noqa: E402
import invariants  # noqa: E402
import run_cases  # noqa: E402
import spike  # noqa: E402
from mutations import MUTATIONS  # noqa: E402


def lint(policy_dir: Path) -> list[dict]:
    r = subprocess.run([str(spike.REGAL), "lint", "--format", "json", "--config-file", "lint/regal/config.yaml",
                        "--rules", "lint/regal/rules", str(policy_dir)], cwd=ROOT, capture_output=True, text=True)
    try:
        rep = json.loads(r.stdout)
    except json.JSONDecodeError:
        return [{"error": r.stdout + r.stderr}]
    return [{"rule": f"{v['category']}/{v['title']}", "line": v["location"]["row"]}
            for v in rep.get("violations", [])]


def opa_check(policy_dir: Path) -> str:
    r = subprocess.run([str(spike.OPA), "check", "--capabilities", "capabilities/fragment-capabilities.json",
                        str(policy_dir)], cwd=ROOT, capture_output=True, text=True)
    return "ok" if r.returncode == 0 else r.stdout + r.stderr


def build(xid: str, m: dict) -> tuple[Path, Path, dict]:
    d = spike.OUT / "mutants" / xid
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(ROOT / "policy", d / "policy")
    catalog = json.loads(spike.CATALOG_FILE.read_text())
    for f, old, new in m.get("edits", []):
        p = d / f
        s = p.read_text()
        assert s.count(old) == 1, f"{xid}: mutation anchor not unique in {f}"
        p.write_text(s.replace(old, new))
    catalog["catalog"]["tables"].update(m.get("catalog", {}))
    (d / "catalog.json").write_text(json.dumps(catalog, indent=1))
    return d / "policy", d / "catalog.json", catalog


def main() -> int:
    report = {}
    for xid, m in MUTATIONS.items():
        pol, catf, catalog = build(xid, m)
        rec = {"desc": m["desc"]}
        rec["lint_analyzable"] = [v for v in lint(pol) if v.get("rule", "").startswith("analyzable/")]
        rec["opa_check_fragment"] = opa_check(pol)
        with spike.opa_server(pol, catf) as opa:
            cases = run_cases.evaluate(opa)
            rec["failing_cases"] = [{"id": c["id"], "expected": c["expected"]["decision"], "got": c["got"]["decision"]}
                                    for c in cases if not c["pass"]]
            inv = invariants.check(pol, None, opa)
            rec["invariants_refuted"] = [{k: r.get(k) for k in ("invariant", "mode", "claim", "counterexample", "replay")}
                                         for r in inv if r["result"] == "refuted"]
            rec["invariants_unsupported"] = [r for r in inv if r["result"] == "unsupported"]
            rec["coverage_findings"] = [c for c in cov.coverage(pol, catalog, opa) if c["findings"]]
        rec["diff_vs_reference"] = [smtdiff.diff(spike.POLICY, pol, pkg) for pkg in ("authz.data_plane", "authz.agent")]
        report[xid] = rec
        refuted = sorted({(r["invariant"], r["mode"]) for r in rec["invariants_refuted"]})
        gains = [d["package"] for d in rec["diff_vs_reference"] if d.get("gains")]
        print(f"{xid}: lint={[v['rule'] for v in rec['lint_analyzable']]} cases_failed={[c['id'] for c in rec['failing_cases']]} "
              f"refuted={refuted} diff_gains={gains} coverage={[c['table'] for c in rec['coverage_findings']]}")
    (spike.OUT / "defects.json").write_text(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

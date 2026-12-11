"""W7 proxy: score an independently written policy directory against the
spike's harness: opa check (strict), fragment capabilities, analyzable-subset
lint, the 36 expected decisions, and the SMT invariants.
Usage: python w7/score_policy.py <policy_dir>   (writes out/w7-score.json)"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for d in ("lib", "smt", "tests", "defects"):
    sys.path.insert(0, str(ROOT / d))
import invariants  # noqa: E402
import run_cases  # noqa: E402
import spike  # noqa: E402
from run_defects import lint, opa_check  # noqa: E402


def main() -> int:
    pol = Path(sys.argv[1]).resolve()
    strict = subprocess.run([str(spike.OPA), "check", "--strict", str(pol)], capture_output=True, text=True)
    rec = {"policy": str(pol), "opa_check_strict": "ok" if strict.returncode == 0 else (strict.stdout + strict.stderr)[:800],
           "opa_check_fragment_capabilities": opa_check(pol)[:800],
           "lint_analyzable": [v for v in lint(pol) if v.get("rule", "").startswith("analyzable/")]}
    with spike.opa_server(pol) as opa:
        cases = run_cases.evaluate(opa)
        rec["cases_pass"] = f"{sum(c['pass'] for c in cases)}/{len(cases)}"
        rec["failing_cases"] = [{"id": c["id"], "expected": c["expected"], "got": c["got"]} for c in cases if not c["pass"]]
        try:
            inv = invariants.check(pol, None, opa)
            rec["invariants"] = [{k: r.get(k) for k in ("invariant", "mode", "claim", "result", "detail", "counterexample", "replay")} for r in inv]
        except Exception as e:  # encoder outside its subset
            rec["invariants"] = f"encoder failed: {type(e).__name__}: {e}"
    (spike.OUT / "w7-score.json").write_text(json.dumps(rec, indent=1))
    print(json.dumps({k: v for k, v in rec.items() if k != "invariants"}, indent=1)[:3000])
    if isinstance(rec["invariants"], list):
        for r in rec["invariants"]:
            print(r["invariant"], r["mode"], r["result"], (r.get("detail") or "")[:100], json.dumps(r.get("counterexample"))[:200] if r.get("counterexample") else "")
    else:
        print(rec["invariants"])
    return 0


if __name__ == "__main__":
    sys.exit(main())

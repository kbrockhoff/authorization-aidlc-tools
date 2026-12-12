#!/usr/bin/env python3
"""Seeded translator defects K1-K5: does each check (SymCC I6 proof on the
Cedar model, exhaustive diff against real Keto) catch it?"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PY = sys.executable
EXPECT = {
    "K1": "drop forbid R7 (exclusion lost)",
    "K2": "attribute forbid R8 dropped (unsound polarity)",
    "K3": "context leaf of R5 replaced by true (unsound polarity)",
    "K4": "negated relations not flattened, Keto default max_read_depth 5",
    "K5": "correct translation, Keto default max_read_depth 5",
}
res = []
for m, desc in EXPECT.items():
    subprocess.run([PY, "-I", HERE / "translate.py", "--mutate", m], capture_output=True, text=True)
    out = HERE / f"out-{m}"
    s = json.loads((out / "summary.json").read_text())
    d = subprocess.run([PY, "-I", HERE / "keto_diff.py", "--out", out, "--json", out / "diff.json"],
                       capture_output=True, text=True)
    dj = json.loads((out / "diff.json").read_text())
    row = {"mutation": m, "defect": desc, "proof": s.get("I6_proof"),
           "diff_soundness_violations": len(dj["soundness_violations"]),
           "diff_completeness_gaps": len(dj["completeness_gaps"]),
           "example_hole": dj["soundness_violations"][0] if dj["soundness_violations"] else None}
    res.append(row)
    print(f"{m}: {desc}\n    SymCC I6 proof: {row['proof']:8}  Keto diff: {row['diff_soundness_violations']} holes, "
          f"{row['diff_completeness_gaps']} gaps" + (f"  e.g. {row['example_hole']['user']} {row['example_hole']['action']} {row['example_hole']['resource']}" if row['example_hole'] else ""))
(ROOT / "results" / "keto_mutants.json").write_text(json.dumps(res, indent=1) + "\n")

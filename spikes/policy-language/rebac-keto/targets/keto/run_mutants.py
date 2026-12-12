#!/usr/bin/env python3
"""Seeded translator defects K1-K5: does each check (SymCC I6 proof on the
Cedar model, exhaustive diff against real Keto) catch it?

Exit 0 only if every mutant ran cleanly (fresh outputs, no execution or Keto
errors) and reproduced its documented proof and differential outcome."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PY = sys.executable
# mutation -> (description, expected I6 proof, soundness holes, completeness gaps, required example hole)
EXPECT = {
    "K1": ("drop forbid R7 (exclusion lost)", "refuted", 3, 7, None),
    "K2": ("attribute forbid R8 dropped (unsound polarity)", "refuted", 3, 7, None),
    "K3": ("context leaf of R5 replaced by true (unsound polarity)", "refuted", 7, 0, None),
    "K4": ("negated relations not flattened, Keto default max_read_depth 5", "proved", 1, 58,
           ("mallory", "view", "Document:notes")),
    "K5": ("correct translation, Keto default max_read_depth 5", "proved", 0, 58, None),
}
res, problems = [], []
for m, (desc, exp_proof, exp_holes, exp_gaps, exp_hole) in EXPECT.items():
    out = HERE / f"out-{m}"
    shutil.rmtree(out, ignore_errors=True)  # never read a previous run's outputs
    t = subprocess.run([PY, "-I", HERE / "translate.py", "--mutate", m], capture_output=True, text=True)
    if t.returncode != 0 or not (out / "summary.json").exists():
        problems.append(f"{m}: translate.py failed (exit {t.returncode}): {t.stderr[-400:]}")
        continue
    s = json.loads((out / "summary.json").read_text())
    d = subprocess.run([PY, "-I", HERE / "keto_diff.py", "--out", out, "--json", out / "diff.json"],
                       capture_output=True, text=True)
    # keto_diff exits 1 for soundness holes (expected for some mutants) or errors
    if d.returncode not in (0, 1) or not (out / "diff.json").exists():
        problems.append(f"{m}: keto_diff.py failed (exit {d.returncode}): {d.stderr[-400:]}")
        continue
    dj = json.loads((out / "diff.json").read_text())
    row = {"mutation": m, "defect": desc, "proof": s.get("I6_proof"),
           "diff_soundness_violations": len(dj["soundness_violations"]),
           "diff_completeness_gaps": len(dj["completeness_gaps"]),
           "diff_errors": len(dj["errors"]),
           "example_hole": dj["soundness_violations"][0] if dj["soundness_violations"] else None}
    res.append(row)
    print(f"{m}: {desc}\n    SymCC I6 proof: {row['proof']:8}  Keto diff: {row['diff_soundness_violations']} holes, "
          f"{row['diff_completeness_gaps']} gaps" + (f"  e.g. {row['example_hole']['user']} {row['example_hole']['action']} {row['example_hole']['resource']}" if row['example_hole'] else ""))
    got = (row["proof"], row["diff_soundness_violations"], row["diff_completeness_gaps"])
    if row["diff_errors"]:
        problems.append(f"{m}: {row['diff_errors']} Keto errors, e.g. {dj['errors'][0]}")
    if got != (exp_proof, exp_holes, exp_gaps):
        problems.append(f"{m}: expected proof/holes/gaps {(exp_proof, exp_holes, exp_gaps)}, got {got}")
    if exp_hole and not any((h["user"], h["action"], h["resource"]) == exp_hole for h in dj["soundness_violations"]):
        problems.append(f"{m}: live counterexample {' '.join(exp_hole)} not reproduced")
(ROOT / "results" / "keto_mutants.json").write_text(json.dumps(res, indent=1) + "\n")
for p in problems:
    print("MUTANT CHECK FAILED:", p)
sys.exit(1 if problems else 0)

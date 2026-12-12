#!/usr/bin/env python3
"""Prove the ReBAC invariants with SymCC (for ALL entity stores that
conform to the schema, i.e. every possible relationship graph and
attribute value, not just the snapshot).

Usage: verify.py [--policies FILE] [--json OUT]   exit 0 iff all proved
"""
import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cedarlib  # noqa: E402

V = cedarlib.ROOT / "verify"


def edit_implies_view_rhs(src_text):
    """RB5: relabel every view permit as edit and drop the real edit
    permits. source(edit) => this  means every editor can also view."""
    blocks = re.split(r"(?=@id\()", src_text)
    keep = [b for b in blocks if '"R2.edit"' not in b]
    return "".join(keep).replace('Action::"view"', 'Action::"edit"')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--policies", default=str(cedarlib.POLICIES))
    ap.add_argument("--json")
    a = ap.parse_args()
    pol = Path(a.policies)
    all_envs = cedarlib.envs()
    tmp = Path(tempfile.mkdtemp())
    rb5 = tmp / "RB5_edit_as_view.cedar"
    rb5.write_text(edit_implies_view_rhs(pol.read_text()))

    def env_for(action):
        return [e for e in all_envs if e[1] == f'Action::"{action}"']

    plan = [
        ("RB1", "banned users get nothing (exclusion)", all_envs, V / "RB1_banned.cedar"),
        ("RB2", "contractors never touch confidential (ABAC over ReBAC)", all_envs, V / "RB2_contractor.cedar"),
        ("RB3", "delete = owner AND folder editor (intersection, TTU)", env_for("delete"), V / "RB3_delete.cedar"),
        ("RB4", "purge needs MFA (request context)", env_for("purge"), V / "RB4_purge.cedar"),
        ("RB5", "every editor can view (computed userset monotone)", env_for("edit"), rb5),
        ("RB6", "only owners share", env_for("share"), V / "RB6_share.cedar"),
        ("RB7", "no view without a relationship or public", env_for("view"), V / "RB7_no_stray_view.cedar"),
    ]
    results, ok = [], True
    for iid, desc, envs, rhs in plan:
        runs = [cedarlib.symcc(e, "implies", "--policies1", pol, "--policies2", rhs) for e in envs]
        status = "proved" if all(r["status"] == "proved" for r in runs) else \
                 "refuted" if any(r["status"] == "refuted" for r in runs) else "error"
        ok &= status == "proved"
        secs = sum(r["seconds"] for r in runs)
        print(f"{iid} {status:8} ({len(runs)} env, {secs:.2f}s)  {desc}")
        for r in runs:
            if r["status"] != "proved":
                print(f"    {r['env']}: {r['status']}\n" + "\n".join("      " + l for l in (r["counterexample"] or r["raw"]).split("\n")[:30]))
        results.append({"id": iid, "property": desc, "status": status, "assurance": "proof" if status == "proved" else None,
                        "seconds": round(secs, 3), "runs": runs})
    if a.json:
        Path(a.json).write_text(json.dumps(results, indent=1) + "\n")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()

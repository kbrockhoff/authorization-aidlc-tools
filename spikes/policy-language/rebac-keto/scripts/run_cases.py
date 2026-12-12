#!/usr/bin/env python3
"""Expected decisions for the ReBAC scenario (written from the Zanzibar
intent, before running), checked with the real Cedar evaluator.

Usage: run_cases.py [--json OUT]   exit 0 iff all pass
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cedarlib  # noqa: E402

# (user, action, Type, object, context, expected, why)
CASES = [
    ("alice", "view", "Document", "spec", {}, "allow", "owner of root, inherited root>eng>design>spec (recursive TTU)"),
    ("alice", "share", "Document", "notes", {}, "allow", "owner inherited 4 levels"),
    ("bob", "delete", "Document", "spec", {}, "allow", "owner AND editor of folder design (eng editors inherited)"),
    ("dave", "delete", "Document", "budget", {}, "deny", "owner but not editor of folder root (intersection)"),
    ("alice", "delete", "Document", "roadmap", {}, "deny", "TTU names the editor RELATION; owner of root is not in root#editor"),
    ("carol", "view", "Document", "notes", {}, "deny", "banned directly (exclusion)"),
    ("carol", "edit", "Document", "spec", {}, "allow", "eng#members editor on folder eng, inherited"),
    ("mallory", "view", "Document", "notes", {}, "deny", "banned via q5>q4>q3>q2>q1>q0 nested groups"),
    ("mallory", "view", "Document", "spec", {}, "allow", "all-staff viewer on root, inherited"),
    ("mallory", "view", "Folder", "drafts", {}, "allow", "ban on notes does not propagate to its folder"),
    ("erin", "view", "Folder", "eng", {}, "allow", "direct viewer; folder is internal"),
    ("erin", "view", "Document", "spec", {}, "deny", "contractor on confidential (ABAC forbid)"),
    ("erin", "edit", "Document", "budget", {}, "deny", "sales editor but contractor on confidential"),
    ("dave", "edit", "Document", "budget", {}, "allow", "owner"),
    ("zoe", "view", "Document", "roadmap", {}, "allow", "public (wildcard)"),
    ("zoe", "view", "Document", "notes", {}, "deny", "no relationship"),
    ("frank", "view", "Document", "spec", {}, "allow", "all-staff viewer via root"),
    ("frank", "edit", "Document", "spec", {}, "deny", "viewer only"),
    ("frank", "edit", "Document", "roadmap", {}, "deny", "public grants view only"),
    ("bob", "purge", "Document", "notes", {"mfa": True}, "allow", "owner + MFA"),
    ("bob", "purge", "Document", "notes", {"mfa": False}, "deny", "owner without MFA"),
    ("alice", "edit", "Folder", "drafts", {}, "allow", "owner of root inherited"),
    ("bob", "share", "Folder", "eng", {}, "deny", "editor cannot share"),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    a = ap.parse_args()
    res, fails = [], 0
    for u, act, t, o, ctx, exp, why in CASES:
        dec, pols, _ = cedarlib.authorize(f'User::"{u}"', f'Action::"{act}"', f'{t}::"{o}"', ctx)
        ok = dec == exp
        fails += not ok
        res.append({"user": u, "action": act, "resource": f"{t}::{o}", "context": ctx,
                    "expected": exp, "actual": dec, "policies": pols, "pass": ok, "why": why})
        print(f"{'PASS' if ok else 'FAIL'}  {u:8} {act:7} {t}::{o:8} {json.dumps(ctx):14} -> {dec:5} {pols}  # {why}")
    print(f"\n{len(CASES) - fails}/{len(CASES)} expected decisions match")
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1) + "\n")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()

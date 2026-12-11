#!/usr/bin/env python3
"""Lint for the analyzable Cedar fragment used in this spike.

Runs on Cedar's own JSON AST (`cedar translate-policy`), so there is no
second parser to trust.

  L0  strict schema validation passes (`cedar validate --validation-mode strict`)
  L1  every policy has @id (traceability, G3b)
  L2  rank literals compared with .classification / .clearance are 0..2
  L3  open-set tool rule (I4): a permit that can apply to the agent plane
      (resource Gateway, or unconstrained) must name its tool actions
      literally (`action == A` or `action in [A, B]` with concrete tool
      actions, i.e. names containing "___"). Group scopes (`in crm`) or an
      unconstrained action would cover tools added later.
  L4  entity data: every Table has classification 0..2; every User
      clearance 0..2 (coverage gap / X5).

Usage: lint.py [--policies FILE] [--entities FILE]
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import symcc  # noqa: E402

RANK_ATTRS = {"classification", "clearance"}
CMP = {"==", "!=", "<", "<=", ">", ">="}


def walk(node, out):
    if isinstance(node, dict):
        for op in CMP:
            if op in node and isinstance(node[op], dict) and "left" in node[op]:
                l, r = node[op]["left"], node[op]["right"]
                for a, b in ((l, r), (r, l)):
                    if isinstance(a, dict) and "." in a and a["."].get("attr") in RANK_ATTRS:
                        if isinstance(b, dict) and "Value" in b and isinstance(b["Value"], int):
                            out.append((a["."]["attr"], b["Value"]))
        for v in node.values():
            walk(v, out)
    elif isinstance(node, list):
        for v in node:
            walk(v, out)


def lint(policies, entities=None, schema=symcc.SCHEMA):
    findings = []
    v = subprocess.run([symcc.CEDAR, "validate", "-s", str(schema), "-p", str(policies),
                        "--validation-mode", "strict", "-f", "plain"], capture_output=True, text=True)
    if v.returncode != 0:
        findings.append(("L0", "-", v.stdout.strip() + v.stderr.strip()))
    r = subprocess.run([symcc.CEDAR, "translate-policy", "--direction", "cedar-to-json", "-p", str(policies)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        findings.append(("L0", "-", r.stderr.strip()))
        return findings
    ps = json.loads(r.stdout)["staticPolicies"]
    for pid, p in ps.items():
        name = p.get("annotations", {}).get("id")
        if not name:
            findings.append(("L1", pid, "policy has no @id annotation"))
            name = pid
        lits = []
        walk(p.get("conditions", []), lits)
        for attr, val in lits:
            if not 0 <= val <= 2:
                findings.append(("L2", name, f"rank literal {val} on .{attr} outside 0..2"))
        if p["effect"] == "permit":
            res = p["resource"]
            agent_possible = res["op"] == "All" or (res["op"] == "is" and res["entity_type"] == "Gateway") or (
                res["op"] == "==" and res.get("entity", {}).get("type") == "Gateway")
            if agent_possible:
                act = p["action"]
                if act["op"] == "All":
                    findings.append(("L3", name, "permit with unconstrained action can match tools added later"))
                elif act["op"] == "==":
                    if "___" not in act["entity"]["id"]:
                        findings.append(("L3", name, f"permit scoped to non-tool action {act['entity']['id']}"))
                elif act["op"] == "in":
                    ents = act.get("entities") or [act.get("entity")]
                    for e in ents:
                        if "___" not in e["id"]:
                            findings.append(("L3", name, f"permit scoped to action group {e['id']} (covers tools added later)"))
    if entities:
        for e in json.loads(Path(entities).read_text()):
            t, i, a = e["uid"]["type"], e["uid"]["id"], e.get("attrs", {})
            if t == "Table" and not (isinstance(a.get("classification"), int) and 0 <= a["classification"] <= 2):
                findings.append(("L4", f"Table::{i}", "no valid classification (untagged resource / coverage gap)"))
            if t == "User" and not (isinstance(a.get("clearance"), int) and 0 <= a["clearance"] <= 2):
                findings.append(("L4", f"User::{i}", "clearance outside 0..2"))
    return findings


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--policies", default=str(ROOT / "policy" / "policies.cedar"))
    ap.add_argument("--entities", default=str(ROOT / "policy" / "entities.json"))
    a = ap.parse_args()
    f = lint(a.policies, a.entities)
    for code, where, msg in f:
        print(f"{code} {where}: {msg}")
    print(f"lint: {len(f)} finding(s)")
    sys.exit(1 if f else 0)

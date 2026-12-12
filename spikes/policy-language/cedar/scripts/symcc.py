"""Thin wrapper around `cedar symcc` (cedar-policy-cli 4.15.0, feature
`analyze`, SymCC 0.9.1, cvc5 1.3.1). Every call is one SymCC query over
ONE request environment (principal type, action, resource type); the
callers loop over all environments of the schema.
"""
import json
import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CEDAR = os.environ.get("CEDAR", str(ROOT / ".tools" / "bin" / "cedar"))
CVC5 = os.environ.get("CVC5", str(ROOT / ".tools" / "bin" / "cvc5"))
SCHEMA = ROOT / "policy" / "schema.cedarschema"


def envs(schema=SCHEMA, actions=None):
    """All (principalType, action, resourceType) triples in the schema."""
    r = subprocess.run([CEDAR, "translate-schema", "--direction", "cedar-to-json", "-s", str(schema)],
                       capture_output=True, text=True, check=True)
    d = json.loads(r.stdout)
    out = []
    for ns, body in d.items():
        pre = f"{ns}::" if ns else ""
        for a, spec in body.get("actions", {}).items():
            at = spec.get("appliesTo")
            if not at:
                continue
            if actions is not None and a not in actions:
                continue
            for p in at.get("principalTypes", []):
                for rt in at.get("resourceTypes", []):
                    out.append((pre + p, f'{pre}Action::"{a}"', pre + rt))
    return out


def run(env, sub, *args, schema=SCHEMA, counterexample=True):
    p, a, r = env
    cmd = [CEDAR, "symcc", "--cvc5-path", CVC5, "--principal-type", p, "--action", a,
           "--resource-type", r, "-s", str(schema)]
    if counterexample:
        cmd.append("--counterexample")
    cmd += [sub, *args]
    t0 = time.time()
    res = subprocess.run(cmd, capture_output=True, text=True)
    dt = time.time() - t0
    out = (res.stdout + res.stderr).strip()
    if "DOES NOT HOLD" in out:
        status = "refuted"
    elif "VERIFIED" in out:
        status = "proved"
    else:
        status = "error"
    cex = None
    if status == "refuted" and "Counterexample" in out:
        cex = out.split("Counterexample found:", 1)[-1].strip()
    rel = lambda x: x.replace(str(ROOT) + "/", "").replace(str(ROOT), ".") if x else x
    out = rel(out)
    cex = rel(cex)
    return {"env": list(env), "query": sub, "status": status, "seconds": round(dt, 3),
            "counterexample": cex, "raw": out if status == "error" else out.split("\n")[0],
            "cmd": rel("cedar " + " ".join(cmd[1:2] + ["--cvc5-path", "$CVC5"] + [f"'{c}'" if " " in c or '"' in c else c for c in cmd[4:]]))}


def compact_cex(cex, keep_types=("User", "Table", "Column", "Row", "Database", "Gateway")):
    """Drop the action/enum noise from a counterexample for display."""
    if not cex:
        return cex
    lines = cex.split("\n")
    head = [l for l in lines[:2]]
    body, keep, depth = [], False, 0
    for l in lines[2:]:
        s = l.strip()
        if depth == 0 and any(s.startswith(t + "::") for t in keep_types) and s.endswith("{"):
            keep = True
        if keep:
            body.append(l)
            depth += s.count("{") - s.count("}")
            if depth == 0:
                keep = False
    return "\n".join(head + body)

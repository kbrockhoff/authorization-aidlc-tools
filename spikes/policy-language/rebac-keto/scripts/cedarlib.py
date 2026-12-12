"""Thin wrappers around the cedar CLI (cedar-policy-cli 4.15.0 with
SymCC; reused from ../cedar/.tools) for the ReBAC spike."""
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CEDAR_TOOLS = ROOT.parent / "cedar" / ".tools" / "bin"
CEDAR = os.environ.get("CEDAR", str(CEDAR_TOOLS / "cedar"))
CVC5 = os.environ.get("CVC5", str(CEDAR_TOOLS / "cvc5"))
SCHEMA = ROOT / "policy" / "schema.cedarschema"
POLICIES = ROOT / "policy" / "policies.cedar"
ENTITIES = ROOT / "policy" / "entities.json"


def authorize(principal, action, resource, context=None, policies=POLICIES,
              entities=ENTITIES, schema=SCHEMA):
    """Return ("allow"|"deny"|"error", [policy ids], raw)."""
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(context or {}, f)
        ctx = f.name
    cmd = [CEDAR, "authorize", "-p", str(policies), "--entities", str(entities),
           "-s", str(schema), "--principal", principal, "--action", action,
           "--resource", resource, "-c", ctx, "-v"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    os.unlink(ctx)
    first = r.stdout.strip().split("\n")[0] if r.stdout.strip() else ""
    dec = "allow" if first.startswith("ALLOW") else "deny" if first.startswith("DENY") else "error"
    pols = []
    if "note:" in r.stdout:
        pols = [l.strip() for l in r.stdout.split("note:")[-1].split("\n")[1:] if l.strip()]
    return dec, pols, r.stdout + r.stderr


def symcc(env, sub, *args, schema=SCHEMA):
    p, a, rt = env
    cmd = [CEDAR, "symcc", "--cvc5-path", CVC5, "--principal-type", p, "--action", a,
           "--resource-type", rt, "-s", str(schema), "--counterexample", sub, *map(str, args)]
    t0 = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True)
    out = (r.stdout + r.stderr).strip()
    status = "refuted" if "DOES NOT HOLD" in out else "proved" if "VERIFIED" in out else "error"
    cex = out.split("Counterexample found:", 1)[-1].strip() if status == "refuted" and "Counterexample" in out else None
    rel = lambda s: s.replace(str(ROOT) + "/", "") if s else s
    return {"env": list(env), "query": sub, "status": status, "seconds": round(time.time() - t0, 3),
            "counterexample": rel(cex), "raw": rel(out if status == "error" else out.split("\n")[0])}


def envs(schema=SCHEMA):
    r = subprocess.run([CEDAR, "translate-schema", "--direction", "cedar-to-json", "-s", str(schema)],
                       capture_output=True, text=True, check=True)
    d = json.loads(r.stdout)
    out = []
    for _ns, body in d.items():
        for a, spec in body.get("actions", {}).items():
            at = spec.get("appliesTo") or {}
            for p in at.get("principalTypes", []):
                for rt in at.get("resourceTypes", []):
                    out.append((p, f'Action::"{a}"', rt))
    return out


def requests(entities_path=ENTITIES):
    """Every (principal, action, resource, context) in the snapshot domain.
    purge is checked with mfa true and false."""
    ents = json.loads(Path(entities_path).read_text())
    users = [e["uid"]["id"] for e in ents if e["uid"]["type"] == "User"]
    objs = [(e["uid"]["type"], e["uid"]["id"]) for e in ents if e["uid"]["type"] in ("Folder", "Document")]
    out = []
    for u in users:
        for t, o in objs:
            for act in ("view", "edit", "share"):
                out.append((u, act, t, o, {}))
            if t == "Document":
                out.append((u, "delete", t, o, {}))
                out.append((u, "purge", t, o, {"mfa": True}))
                out.append((u, "purge", t, o, {"mfa": False}))
    return out

#!/usr/bin/env python3
"""Run every case in inputs/expected-decisions.yaml through the real
Cedar evaluator (cedar CLI 4.15.0) and report pass/fail.

Data-plane table reads produce three things, all from Cedar:
  * decision   : `cedar authorize` on Table::"<t>"
  * columns    : `cedar authorize` on every Column::"<t>.<c>"
  * row_filter : residual of `cedar partially-authorize` on a Row whose
                 region is unknown("row.region"), translated to SQL.
                 Cross-checked against concrete authorization of every
                 Row slice (exhaustive over the finite region domain).

Usage: run_cases.py [--policies FILE] [--json OUT] [--quiet]
Exit code 0 iff all cases pass.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPO = ROOT.parents[2]
sys.path.insert(0, str(HERE))
import gen_entities  # noqa: E402
import yaml  # noqa: E402

CEDAR = os.environ.get("CEDAR", str(ROOT / ".tools" / "bin" / "cedar"))
SCHEMA = ROOT / "policy" / "schema.cedarschema"
EXPECTED = REPO / "spikes" / "policy-language" / "inputs" / "expected-decisions.yaml"


def cedar_authorize(policies, entities, principal, action, resource, context=None, validate=True):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(context or {}, f)
        ctx = f.name
    cmd = [CEDAR, "authorize", "-p", str(policies), "--entities", str(entities),
           "--principal", principal, "--action", action, "--resource", resource,
           "-c", ctx, "-v", "-f", "plain"]
    if validate:
        cmd += ["-s", str(SCHEMA)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    os.unlink(ctx)
    out = r.stdout + r.stderr
    if "ALLOW" in r.stdout.split("\n")[0:2] or r.stdout.strip().startswith("ALLOW"):
        dec = "allow"
    elif r.stdout.strip().startswith("DENY"):
        dec = "deny"
    else:
        dec = "error"
    pols = re.findall(r"^\s+(\S+)\s*$", r.stdout.split("note:")[-1], re.M) if "note:" in r.stdout else []
    return dec, pols, out


def row_filter_residual(policies, entities_list, principal, table, rowcol):
    """Partial-evaluate read on a Row of `table` whose region is unknown."""
    ents = list(entities_list)
    rid = f"{table}#?"
    ents.append({"uid": {"type": "Row", "id": rid},
                 "attrs": {"table": {"__entity": {"type": "Table", "id": table}},
                           "region": {"__extn": {"fn": "unknown", "arg": "row.region"}}},
                 "parents": [{"type": "Table", "id": table}]})
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(ents, f)
        ef = f.name
    r = subprocess.run([CEDAR, "partially-authorize", "-p", str(policies), "--entities", ef,
                        "--principal", principal, "--action", 'Action::"read"',
                        "--resource", f'Row::"{rid}"'], capture_output=True, text=True)
    os.unlink(ef)
    return r.stdout.strip()


def residual_to_sql(residual, rowcol):
    """Translate the residual to a SQL row predicate.

    Recognised shapes (all that this policy produces):
      ALLOW                          -> None (all rows)
      DENY                           -> "FALSE"
      UNKNOWN + forbid when {... !(false || [R1,R2].contains(unknown("row.region")))}
                                     -> "<col> IN ('R1','R2')"
    Anything else -> raises (reported as untranslatable).
    """
    first = residual.split("\n", 1)[0]
    if first == "ALLOW":
        return None
    if first == "DENY":
        return "FALSE"
    body = residual.split("\n", 1)[1]
    pols = re.findall(r'@id\("([^"]+)"\)\n(permit|forbid)\(principal, action, resource\) when \{ (.*) \};', body)
    if len(pols) != 1 or pols[0][1] != "forbid":
        raise ValueError(f"untranslatable residual: {residual!r}")
    cond = pols[0][2]
    m = re.search(r'\[([^\]]*)\]\.contains\(unknown\("row\.region"\)\)', cond)
    stripped = re.sub(r'\[([^\]]*)\]\.contains\(unknown\("row\.region"\)\)', "X", cond).replace(" ", "")
    # Simplify the (unsimplified) partial-eval residual: drop `true&&(...)`
    # wrappers and `false||` disjuncts until a fixpoint.
    prev = None
    while prev != stripped:
        prev = stripped
        stripped = re.sub(r"^true&&\((.*)\)$", r"\1", stripped)
        stripped = stripped.replace("(false||X)", "X").replace("(X)", "X")
    if not m or stripped not in ("!X", "!(X)"):
        raise ValueError(f"untranslatable residual: {cond!r}")
    vals = re.findall(r'Region::"(\w+)"', m.group(1))
    return f"{rowcol} IN (" + ", ".join(f"'{v}'" for v in vals) + ")"


def norm_filter(s):
    return None if s is None else re.sub(r"\s+", " ", s.replace('"', "'")).strip()


def decimal_json(v):
    return {"__extn": {"fn": "decimal", "arg": f"{float(v):.4f}"}}


def run(policies, entities_list=None, quiet=False):
    exp = yaml.safe_load(EXPECTED.read_text())
    entities_list = entities_list or gen_entities.build()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(entities_list, f)
        entities = f.name
    tables = {e["uid"]["id"]: e for e in entities_list if e["uid"]["type"] == "Table"}
    cols = {}
    for e in entities_list:
        if e["uid"]["type"] == "Column":
            cols.setdefault(e["attrs"]["table"]["__entity"]["id"], []).append(e["uid"]["id"].split(".")[-1])
    results = []
    for c in exp["data_plane"]:
        res = c["resource"]
        rtype = "Column" if res.count(".") == 2 else "Table"
        principal = f'User::"{c["principal"]}"'
        dec, pols, raw = cedar_authorize(policies, entities, principal, f'Action::"{c["action"]}"', f'{rtype}::"{res}"')
        got = {"decision": dec, "determining_policies": pols}
        ok = dec == c["decision"]
        notes = []
        if dec == "allow" and c["action"] == "read" and rtype == "Table":
            readable = []
            for col in cols.get(res, []):
                d2, _, _ = cedar_authorize(policies, entities, principal, 'Action::"read"', f'Column::"{res}.{col}"')
                if d2 == "allow":
                    readable.append(col)
            got["columns"] = readable
            rowcol = tables[res]["attrs"].get("row_region_column")
            if rowcol:
                residual = row_filter_residual(policies, entities_list, principal, res, rowcol)
                got["residual"] = residual
                try:
                    got["row_filter"] = residual_to_sql(residual, rowcol)
                except ValueError as e:
                    got["row_filter"] = f"UNTRANSLATABLE: {e}"
                # exhaustive cross-check over concrete Row slices
                allowed = []
                for reg in gen_entities.ROW_REGIONS:
                    d3, _, _ = cedar_authorize(policies, entities, principal, 'Action::"read"', f'Row::"{res}#{reg}"')
                    if d3 == "allow":
                        allowed.append(reg)
                got["rows_allowed_concrete"] = allowed
                enum_filter = None if len(allowed) == len(gen_entities.ROW_REGIONS) and got["row_filter"] is None else (
                    f"{rowcol} IN (" + ", ".join(f"'{v}'" for v in allowed) + ")")
                if norm_filter(enum_filter) != norm_filter(got["row_filter"]):
                    notes.append(f"residual/concrete mismatch: {got['row_filter']} vs {enum_filter}")
                    ok = False
            else:
                got["row_filter"] = None
            if "columns" in c and sorted(c["columns"]) != sorted(got["columns"]):
                ok = False
                notes.append("columns differ")
            if "row_filter" in c and norm_filter(c["row_filter"]) != norm_filter(got["row_filter"]):
                ok = False
                notes.append("row_filter differs")
        results.append({"id": c["id"], "pass": ok, "expected": {k: c.get(k) for k in ("decision", "columns", "row_filter")},
                        "got": got, "notes": notes})
    known_tools = {"crm.lookup_customer", "crm.issue_refund", "crm.delete_customer"}
    for c in exp["agent_plane"]:
        tool = c["tool"]
        action = 'Action::"' + tool.replace(".", "___") + '"'
        inp = {}
        for k, v in (c.get("input") or {}).items():
            inp[k] = decimal_json(v) if k == "amount" else v
        # A tool unknown to the schema cannot pass request validation; it
        # is evaluated without the schema (what a gateway would do if a
        # tool appeared before the policy was regenerated).
        validate = tool in known_tools
        dec, pols, raw = cedar_authorize(policies, entities, f'User::"{c["on_behalf_of"]}"', action,
                                         'Gateway::"crm"', {"input": inp}, validate=validate)
        ok = dec == c["decision"]
        results.append({"id": c["id"], "pass": ok, "expected": {"decision": c["decision"]},
                        "got": {"decision": dec, "determining_policies": pols, "schema_validated": validate},
                        "notes": [] if ok else [raw.strip()[:400]]})
    os.unlink(entities)
    if not quiet:
        for r in results:
            g = r["got"]
            extra = ""
            if "columns" in g:
                extra = f" cols={g['columns']} filter={g.get('row_filter')}"
            print(f"{'PASS' if r['pass'] else 'FAIL'} {r['id']:6} {g['decision']:5} by={','.join(g['determining_policies']) or '-'}{extra} {' '.join(r['notes'])}")
        n = sum(r["pass"] for r in results)
        print(f"\n{n}/{len(results)} cases pass")
    return results


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--policies", default=str(ROOT / "policy" / "policies.cedar"))
    ap.add_argument("--json")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    res = run(a.policies, quiet=a.quiet)
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1) + "\n")
    sys.exit(0 if all(r["pass"] for r in res) else 1)

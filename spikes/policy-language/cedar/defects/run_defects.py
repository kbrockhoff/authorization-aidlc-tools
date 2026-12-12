#!/usr/bin/env python3
"""Apply each seeded source defect (inputs/defects.md X1-X8) to a copy of
policy/policies.cedar (or the catalog, for X5) and run every detector:

  lint       scripts/lint.py (validator + structural lint)       built-in + small custom
  cases      scripts/run_cases.py (36 expected decisions)        testing
  symcc      scripts/verify.py (I1-I5, I7 SymCC proofs)          proof

Writes defects/<ID>/policies.cedar and results/defects.json.
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "scripts"))
import gen_entities  # noqa: E402
import lint  # noqa: E402
import run_cases  # noqa: E402
import symcc  # noqa: E402
import verify  # noqa: E402

SRC = (ROOT / "policy" / "policies.cedar").read_text()

P6_BLOCKS = [
    '@id("P6.table")', '@id("P6.column")', '@id("P6.row")', '@id("P6.agent")']


def drop_policy(text, ident):
    start = text.index(ident)
    end = text.index("};", start) + 2
    return text[:start] + f"// [defect] removed {ident}\n" + text[end:]


def sub(text, old, new, count=1):
    assert text.count(old) >= count, f"mutation anchor not found: {old!r}"
    return text.replace(old, new)


def x1a(t):  # remove P6 entirely
    for b in P6_BLOCKS:
        t = drop_policy(t, b)
    return t


def x1b(t):  # P6 applies to read only (not describe)
    for b in P6_BLOCKS[:3]:
        i = t.index(b)
        j = t.index("forbid (principal, action,", i)
        t = t[:j] + 'forbid (principal, action == Action::"read",' + t[j + len("forbid (principal, action,"):]
    return t


def x2(t):  # P1 clearance comparison -> any clearance
    t = sub(t, "resource.classification <= principal.clearance", "true", 1)
    t = sub(t, "resource.table.classification <= principal.clearance", "true", 2)
    return t


def x3(t):  # unconstrained crm permit for sales roles
    return t + '''
// [defect X3] agents may invoke any crm tool for sales roles
@id("X3")
permit (principal, action in Action::"crm", resource)
when { principal.domains.contains(Domain::"sales") };
'''


def x4(t):  # drop amount bound for sales roles
    return sub(t, '''  context.input.amount.greaterThan(decimal("0.0")) &&
  context.input.amount.lessThanOrEqual(decimal("500.0"))''',
               '''  context.input.amount.greaterThan(decimal("0.0"))''')


def _must_change(fn):
    def wrapped(t):
        out = fn(t)
        assert out != t, f"mutation {fn.__name__} changed nothing"
        return out
    return wrapped


@_must_change
def x7(t):  # A2 without the positivity check (the scenario as first written)
    return t.replace("  context.input.amount.greaterThan(decimal(\"0.0\")) &&\n", "")


@_must_change
def x8(t):  # A2 keyed on role name only (employment not checked)
    return t.replace('  principal.employment == Employment::"employee" &&\n', "")


A1_COND = '''  principal.domains.contains(Domain::"sales") &&
  principal.clearance >= 2 &&
  principal.employment != Employment::"contractor"'''


def x6a(t):  # lookup for anyone with sales in domains (P6.agent forbid still present)
    return sub(t, A1_COND, '  principal.domains.contains(Domain::"sales")')


def x6b(t):  # same, and the agent-plane P6 forbid is absent (as defects.md describes)
    return drop_policy(x6a(t), '@id("P6.agent")')


DEFECTS = {
    "X1a": ("Remove P6 (contractor exception) entirely", x1a),
    "X1b": ("P6 applies only to read, not describe", x1b),
    "X2": ("P1 clearance comparison replaced by 'any clearance'", x2),
    "X3": ("Permit any crm tool for sales roles", x3),
    "X4": ("Drop amount bound from A2 for sales roles", x4),
    "X6a": ("A1 = 'sales in domains' (agent P6 forbid still present)", x6a),
    "X6b": ("A1 = 'sales in domains', no agent-plane P6", x6b),
    "X7": ("A2 accepts zero and negative refund amounts", x7),
    "X8": ("A2 keyed on role name only (contractor with a sales role can refund)", x8),
}


def main():
    out = {}
    for did, (desc, fn) in DEFECTS.items():
        d = HERE / did
        d.mkdir(exist_ok=True)
        pf = d / "policies.cedar"
        pf.write_text(fn(SRC))
        lf = lint.lint(pf, ROOT / "policy" / "entities.json")
        cases = run_cases.run(pf, quiet=True)
        failed_cases = [c["id"] for c in cases if not c["pass"]]
        inv, _ = verify.invariants(pf)
        refuted = {k: v for k, v in inv.items() if v["status"] != "proved"}
        cex = {}
        for k, v in refuted.items():
            f = v["failing"][0]
            cex[k] = {"env": f["env"], "status": f["status"],
                      "counterexample": symcc.compact_cex(f["counterexample"]) if f["counterexample"] else f["raw"]}
        out[did] = {"mutation": desc, "file": str(pf.relative_to(ROOT)),
                    "lint": [list(x) for x in lf], "cases_failed": failed_cases,
                    "invariants_refuted": {k: v["status"] for k, v in refuted.items()},
                    "counterexamples": cex}
        print(f"{did:4} lint={len(lf)} cases_failed={failed_cases} invariants={ {k: v['status'] for k, v in refuted.items()} }")

    # X5: catalog defect (new table with no classification)
    extra = {"hr.compensation_bands": (None, ["grade", "salary_min", "salary_max"], [], None)}
    ents = gen_entities.build(extra_tables=extra)
    ef = HERE / "X5" / "entities.json"
    ef.parent.mkdir(exist_ok=True)
    ef.write_text(json.dumps(ents, indent=1) + "\n")
    lf = lint.lint(ROOT / "policy" / "policies.cedar", ef)
    r = subprocess.run([symcc.CEDAR, "authorize", "-s", str(symcc.SCHEMA), "-p", str(ROOT / "policy" / "policies.cedar"),
                        "--entities", str(ef), "--principal", 'User::"hr_partner"', "--action", 'Action::"read"',
                        "--resource", 'Table::"hr.compensation_bands"', "-f", "plain"], capture_output=True, text=True)
    out["X5"] = {"mutation": "Add hr.compensation_bands with no classification", "file": str(ef.relative_to(ROOT)),
                 "lint": [list(x) for x in lf],
                 "schema_conformance": (r.stdout + r.stderr).strip()[:600].replace(str(ROOT) + "/", ""),
                 "note": "Entity data is rejected by schema conformance before any decision; see also LF plan untagged report."}
    print(f"X5   lint={lf} conformance={(r.stdout + r.stderr).strip()[:160]!r}")
    (ROOT / "results" / "defects.json").write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()

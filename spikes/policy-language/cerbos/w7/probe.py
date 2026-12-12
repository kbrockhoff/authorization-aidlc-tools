"""W7 proxy: which feedback layer catches typical (LLM-style) authoring
mistakes in Cerbos policies? Each probe edits a copy of the reference policy
and records: `cerbos compile` (schema/CEL type check), the generated test
suite, and the Z3 encoder (lint + rule reachability + invariants)."""
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SPIKE = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SPIKE, "verify"), os.path.join(SPIKE, "scripts"), os.path.join(SPIKE, "defects")]
from cerbos_z3 import LintError, Model  # noqa: E402
from crosscheck import reachability  # noqa: E402
from invariants import INVARIANTS  # noqa: E402
from run_defects import run_tests  # noqa: E402
from scenario_model import CERBOS, POLICIES  # noqa: E402

PROBES = {
    "int-literal-vs-double": ("A2 bound written as int literal 500 (JSON numbers arrive as double)",
                              "mcp_tool.yaml", "R.attr.input.amount <= 500.0", "R.attr.input.amount <= 500"),
    "list-contains-method": ("P1 written as P.attr.domains.contains(R.attr.domain)",
                             "common_variables.yaml", "domain_ok: R.attr.domain in P.attr.domains", "domain_ok: P.attr.domains.contains(R.attr.domain)"),
    "effect-shorthand": ("effect: ALLOW instead of EFFECT_ALLOW", "table.yaml",
                         "      effect: EFFECT_ALLOW\n      roles: [\"*\"]\n      condition:\n        match:\n          expr: V.is_public",
                         "      effect: ALLOW\n      roles: [\"*\"]\n      condition:\n        match:\n          expr: V.is_public"),
    "attr-typo-in-deny": ("P6 deny references R.attr.clasification (typo) - error makes the DENY silently not match",
                          "common_variables.yaml", 'contractor_on_confidential: P.attr.employment == "contractor" && R.attr.classification == "confidential"',
                          'contractor_on_confidential: P.attr.employment == "contractor" && R.attr.clasification == "confidential"'),
    "action-typo": ("P1 lists action `raed` instead of `read`", "table.yaml", "    - name: P1_domain_read\n      actions: [read, describe]",
                    "    - name: P1_domain_read\n      actions: [raed, describe]"),
    "missing-roles": ("rule without roles/derivedRoles", "row.yaml", "    - name: P2_P4_public_read_rows\n      actions: [read]\n      effect: EFFECT_ALLOW\n      roles: [\"*\"]",
                      "    - name: P2_P4_public_read_rows\n      actions: [read]\n      effect: EFFECT_ALLOW"),
    "string-vs-bool": ("pii compared to the string \"true\"", "common_variables.yaml", "pii_ok: (!R.attr.pii) || P.attr.pii_access",
                       'pii_ok: R.attr.pii == "false" || P.attr.pii_access == "true"'),
}


def main():
    root = os.path.join(SPIKE, "out", "w7")
    shutil.rmtree(root, ignore_errors=True)
    res = {}
    for pid, (desc, fn, old, new) in PROBES.items():
        d = os.path.join(root, pid)
        shutil.copytree(POLICIES, d)
        p = os.path.join(d, fn)
        s = open(p).read()
        assert old in s, pid
        open(p, "w").write(s.replace(old, new))
        comp = subprocess.run([CERBOS, "compile", "--skip-tests", "--no-color", d], capture_output=True, text=True)
        r = {"description": desc, "compile_ok": comp.returncode == 0,
             "compile_msg": (comp.stdout + comp.stderr).strip().splitlines()[:4]}
        r["tests"] = run_tests(d) if comp.returncode == 0 else "not run"
        try:
            m = Model(d)
            reach = reachability(m)
            r["z3_unreachable_rules"] = [k for k, v in reach.items() if v != "sat"]
            r["z3_invariants_refuted"] = [k for k, f in INVARIANTS.items() if f(m)["status"] == "refuted"]
        except LintError as e:
            r["z3_lint"] = str(e)[:200]
        except Exception as e:  # noqa: BLE001
            r["z3_error"] = f"{type(e).__name__}: {e}"[:200]
        res[pid] = r
        t = r["tests"]
        print(f"{pid:24} compile={'ok' if r['compile_ok'] else 'FAIL'} tests={t if isinstance(t, str) else t.get('failed')} "
              f"z3={r.get('z3_lint') or r.get('z3_error') or ('unreachable=' + str(r.get('z3_unreachable_rules')) + ' refuted=' + str(r.get('z3_invariants_refuted')))}")
        if not r["compile_ok"]:
            print("     ", " | ".join(r["compile_msg"])[:300])
    json.dump(res, open(os.path.join(SPIKE, "out", "w7_probe.json"), "w"), indent=1, default=str)


if __name__ == "__main__":
    main()

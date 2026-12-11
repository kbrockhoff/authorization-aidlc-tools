"""Seeded defects X1-X6 (inputs/defects.md) applied to copies of the
reference policy. For each mutant:
  tested : `cerbos compile` + the generated test suite (expected decisions)
  proof  : Z3 invariants I1-I5 + two supplementary spec properties
  replay : every Z3 counterexample is sent to a real PDP loaded with the mutant
"""
import json
import os
import shutil
import subprocess
import sys

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
SPIKE = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SPIKE, "verify"))
sys.path.insert(0, os.path.join(SPIKE, "scripts"))
from cerbos_z3 import Model, describe_model  # noqa: E402
from invariants import INVARIANTS, replay, solve  # noqa: E402
from scenario_model import CERBOS, POLICIES  # noqa: E402
from pdp import PDP  # noqa: E402

P6_TABLE = """    - name: P6_contractor_deny
      actions: ["*"]
      effect: EFFECT_DENY
      roles: ["*"]
      condition:
        match:
          expr: V.contractor_on_confidential
"""

MUTANTS = {
    "X1a": ("Remove P6 (contractor deny) from every kind",
            [(f, P6_TABLE, "") for f in ("table.yaml", "column.yaml", "row.yaml")]),
    "X1b": ("P6 applies to `read` only, not `describe`",
            [(f, P6_TABLE, P6_TABLE.replace('actions: ["*"]', "actions: [read]")) for f in ("table.yaml", "column.yaml", "row.yaml")]),
    "X1c": ("P6 scoped to the role `sales_contractor` instead of roles [\"*\"] (cross-role deny pitfall)",
            [(f, P6_TABLE, P6_TABLE.replace('roles: ["*"]', "roles: [sales_contractor]")) for f in ("table.yaml", "column.yaml", "row.yaml")]),
    "X1d": ("P6 via a derived role `contractor` whose parentRoles are [sales_contractor]",
            "derived_narrow"),
    "X2": ("P1 clearance comparison replaced by 'any clearance'",
           [("common_variables.yaml", "clearance_ok: C.rank[R.attr.classification] <= C.rank[P.attr.clearance]", "clearance_ok: true")]),
    "X3": ("Add: agents may invoke any `crm` tool for sales roles (no tool-name restriction)",
           [("mcp_tool.yaml", "    - name: A3_destructive_deny", """    - name: X3_any_crm_tool_for_sales
      actions: [invoke]
      effect: EFFECT_ALLOW
      roles: [sales_analyst_us, sales_analyst_eu, sales_contractor]
      condition:
        match:
          expr: R.attr.server == "crm"
    - name: A3_destructive_deny""")]),
    "X4": ("Drop the amount bound from A2 for sales roles",
           [("mcp_tool.yaml", 'R.id == "crm.issue_refund" && R.attr.agent == "sales_assistant" && has(R.attr.input.amount) && R.attr.input.amount <= 500.0',
             'R.id == "crm.issue_refund" && R.attr.agent == "sales_assistant"')]),
    "X6": ("lookup_customer allowed for any principal with sales in domains (ignores P6)",
           [("mcp_tool.yaml", "expr: R.id == \"crm.lookup_customer\" && R.attr.agent == \"sales_assistant\" && V.user_reads_sales_customers",
             "expr: R.id == \"crm.lookup_customer\" && R.attr.agent == \"sales_assistant\" && \"sales\" in P.attr.domains")]),
    "CONTROL-derived-star": ("Control (not a defect): P6 via derived role `contractor` with parentRoles [\"*\"]",
                             "derived_star"),
}


def derived(parent):
    def apply(d):
        with open(os.path.join(d, "derived_roles.yaml"), "w") as f:
            f.write(f"""apiVersion: api.cerbos.dev/v1
derivedRoles:
  name: scenario_derived
  definitions:
    - name: contractor
      parentRoles: [{parent}]
      condition:
        match:
          expr: P.attr.employment == "contractor"
""")
        for fn in ("table.yaml", "column.yaml", "row.yaml"):
            p = os.path.join(d, fn)
            s = open(p).read()
            s = s.replace(P6_TABLE, """    - name: P6_contractor_deny
      actions: ["*"]
      effect: EFFECT_DENY
      derivedRoles: [contractor]
      condition:
        match:
          expr: R.attr.classification == "confidential"
""")
            s = s.replace("  rules:\n", "  importDerivedRoles: [scenario_derived]\n  rules:\n", 1)
            open(p, "w").write(s)
    return apply


def rank(x):
    return z3.If(x == z3.StringVal("public"), 0, z3.If(x == z3.StringVal("internal"), 1, 2))


def sp_clearance(m):
    """Supplementary spec property (P1/P2): data read/describe allowed =>
    resource is public, or (domain in domains and classification <= clearance)."""
    for k in ("table", "column", "row"):
        req = m.request(k, "sp1" + k)
        P, R = req.P, req.R
        dom = R.attr(["domain"]).v
        in_dom = z3.Or([z3.And(dom == z3.StringVal(x), b) for x, b in P.attr(["domains"]).v.items()])
        ok = z3.Or(R.attr(["classification"]).v == z3.StringVal("public"),
                   z3.And(in_dom, rank(R.attr(["classification"]).v) <= rank(P.attr(["clearance"]).v)))
        r = solve(m, req, m.decide(req), [z3.Or(req.action == z3.StringVal("read"), req.action == z3.StringVal("describe")), z3.Not(ok)])
        if r["status"] != "proved":
            return r
    return {"status": "proved", "solver_s": 0}


def sp_refund(m):
    """Supplementary spec property (A2): refund allowed => amount is a number
    <= 10000, and > 500 only for finance_analyst."""
    req = m.request("mcp_tool", "sp2")
    amt = req.R.attr(["input", "amount"])
    ok = z3.And(amt.present, amt.tag == 0, amt.num <= 10000,
                z3.Or(amt.num <= 500, req.roles["finance_analyst"]))
    return solve(m, req, m.decide(req), [req.R.id == z3.StringVal("crm.issue_refund"), req.action == z3.StringVal("invoke"), z3.Not(ok)])


def multirole_cex(m):
    """X1c extra: force a principal that HOLDS the contractor role plus one
    more role, to show the cross-role ALLOW-wins semantics specifically."""
    req = m.request("table", "mr")
    others = [b for r, b in req.roles.items() if r != "sales_contractor"]
    return solve(m, req, m.decide(req), [req.roles["sales_contractor"], z3.Or(others),
                                         req.P.attr(["employment"]).v == z3.StringVal("contractor"),
                                         req.R.attr(["classification"]).v == z3.StringVal("confidential"),
                                         req.action == z3.StringVal("read")])


def run_tests(d):
    p = subprocess.run([CERBOS, "compile", "--no-color", "-o", "json", d], capture_output=True, text=True)
    try:
        j = json.loads(p.stdout)
        suites = j.get("suites") or j.get("testResults", {}).get("suites", [])
        summ = suites[0]["summary"] if suites else {}
        fails = []
        for s in suites:
            for tc in s.get("testCases", []):
                for pr in tc.get("principals", []):
                    for rs in pr.get("resources", []):
                        for ac in rs.get("actions", []):
                            if ac.get("details", {}).get("result") == "RESULT_FAILED":
                                fails.append(f"{tc['name']}:{pr['name']}:{rs['name']}:{ac['name']}")
        return {"exit": p.returncode, "summary": summ.get("overallResult"), "failed": sorted(set(x.split(":")[0] for x in fails)),
                "failed_assertions": len(fails)}
    except Exception:
        return {"exit": p.returncode, "raw": (p.stdout + p.stderr)[-800:]}


def main(only=None):
    out_root = os.path.join(SPIKE, "out", "defects")
    shutil.rmtree(out_root, ignore_errors=True)
    results = {}
    for did, (desc, mut) in MUTANTS.items():
        if only and did not in only:
            continue
        d = os.path.join(out_root, did)
        shutil.copytree(POLICIES, d)
        if isinstance(mut, str):
            derived("sales_contractor" if mut == "derived_narrow" else '"*"')(d)
        else:
            for fn, old, new in mut:
                p = os.path.join(d, fn)
                s = open(p).read()
                assert old in s, (did, fn, old[:60])
                open(p, "w").write(s.replace(old, new))
        r = {"description": desc, "tests": run_tests(d)}
        m = Model(d)
        props = {k: f(m) for k, f in INVARIANTS.items()}
        props["SP-P1-clearance"] = sp_clearance(m)
        props["SP-A2-refund-bound"] = sp_refund(m)
        if did == "X1c":
            props["I2-multirole"] = multirole_cex(m)
        with PDP(policy_dir=d) as pdp:
            for k, v in props.items():
                if v["status"] == "refuted":
                    v["pdp_replay"] = replay(pdp, v["counterexample"])
        r["properties"] = props
        results[did] = r
        refuted = [k for k, v in props.items() if v["status"] == "refuted"]
        confirmed = [k for k, v in props.items() if v.get("pdp_replay", {}).get("pdp_effect") == "EFFECT_ALLOW"]
        print(f"{did:22} tests={r['tests'].get('summary')} failed={r['tests'].get('failed')} | refuted={refuted} | PDP-confirmed={confirmed}")
    with open(os.path.join(SPIKE, "out", "defects.json"), "w") as f:
        json.dump(results, f, indent=1, default=str)
    return results


if __name__ == "__main__":
    main(sys.argv[1:] or None)

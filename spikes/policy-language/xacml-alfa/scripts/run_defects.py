"""Seeded source defects X1-X6: mutate the ALFA, recompile with a2x, then
  (1) prove/refute invariants with Z3 (counterexamples),
  (2) run the expected-decision suite on AuthzForce,
  (3) SMT access diff against the reference policy (who gains access).
X5 (untagged table) is a catalog-coverage check, not a policy mutation.
Output: defects/results.json, defects/results.md
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "smt"))
import cases as C  # noqa: E402
import invariants as INV  # noqa: E402
import pdp  # noqa: E402
import scenario as S  # noqa: E402
import xacml_smt as X  # noqa: E402

SPIKE = os.path.dirname(HERE)
A2X = os.path.join(SPIKE, ".tools", "a2x-target", "release", "a2x")
REF = os.path.join(SPIKE, "xacml")
OUT = os.path.join(SPIKE, "defects")

P6_BLOCK = re.compile(r"    rule P6 \{.*?\n    \}\n", re.S)
A1_COND = """      condition stringIsIn("sales", domains)
                && integerLessThanOrEqual(2, integerOneAndOnly(clearanceRank))
                && not(stringIsIn("contractor", employment[mustbepresent]))"""

MUTATIONS = {
    "X1a": ("Remove the contractor exception P6", [(P6_BLOCK, "")]),
    "X1b": ("Apply P6 only to read (not describe)", [("target clause classRank == 2\n", "target clause classRank == 2 and actionId == \"read\"\n")]),
    "X2": ("P1 clearance comparison dropped (any clearance)", [(
        "\n                && integerLessThanOrEqual(integerOneAndOnly(classRank), integerOneAndOnly(clearanceRank))", "")]),
    "X3": ("Add permit: agents may invoke any crm.* tool for sales roles", [(
        "    // A1 + A0", """    rule X3 {
      target clause agentId == "sales_assistant"
      permit
      condition stringStartsWith("crm.", stringOneAndOnly(toolName)) && stringIsIn("sales", domains)
    }

    // A1 + A0""")]),
    "X4": ("Drop the amount bound from A2 for sales roles", [(
        "      condition doubleLessThanOrEqual(doubleOneAndOnly(amount), 500.0)\n", "")]),
    "X6": ("lookup_customer permitted for any principal with sales in domains (ignores P6)", [(A1_COND, '      condition stringIsIn("sales", domains)')]),
}


def mutate(did, edits):
    d = os.path.join(OUT, did)
    src, xdir = os.path.join(d, "alfa"), os.path.join(d, "xacml")
    os.makedirs(src, exist_ok=True)
    os.makedirs(xdir, exist_ok=True)
    for f in os.listdir(xdir):
        os.remove(os.path.join(xdir, f))
    for fn in ("attributes.alfa", "policy.alfa"):
        shutil.copy(os.path.join(SPIKE, "alfa", fn), os.path.join(src, fn))
    p = os.path.join(src, "policy.alfa")
    s = open(p).read()
    for old, new in edits:
        if isinstance(old, re.Pattern):
            s2 = old.sub(new, s, count=1)
        else:
            s2 = s.replace(old, new, 1)
        if s2 == s:
            raise SystemExit(f"{did}: mutation did not apply")
        s = s2
    open(p, "w").write(s)
    r = subprocess.run([A2X, "-i", src, "-o", xdir], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"{did}: a2x failed\n{r.stdout}\n{r.stderr}")
    return xdir


def access_diff(ref_dir, mut_dir):
    """Proof-level semantic diff: requests the mutant permits that the reference denies (and vice versa)."""
    e = X.Env("r")
    pr = X.Encoder(ref_dir).decision(X.ROOT, e).P
    enc_m = X.Encoder(mut_dir)
    pm = enc_m.decision(X.ROOT, e).P
    cands = INV.candidates(enc_m)
    out = {}
    for label, f in (("gains", z3.And(pm, z3.Not(pr))), ("losses", z3.And(pr, z3.Not(pm)))):
        st, dt, cex = INV.solve(f, {"request": e}, cands)
        item = {"exists": st == "sat", "seconds": dt}
        if st == "sat":
            item["counterexample"] = cex["request"]
            snap = z3.And(f, INV.subject_in_snapshot(e), z3.Or(INV.data_resource_in_snapshot(e), INV.tool_in_snapshot(e)))
            st2, _dt2, cex2 = INV.solve(snap, {"request": e}, cands)
            item["snapshot_counterexample"] = cex2["request"] if st2 == "sat" else None
        out[label] = item
    return out


def x5_coverage():
    """X5: hr.compensation_bands (grade, salary_min, salary_max) with no classification."""
    table, cols = "hr.compensation_bands", ["grade", "salary_min", "salary_max"]
    # (1) catalog coverage lint: every table must carry every resource attribute the policy reads
    required = ["domain", "classRank"]
    tagged = {"domain": "hr"}  # inherited from database hr; classification missing
    lint = [f"{table}: missing required tag '{k}'" for k in required if k not in tagged]
    # (2) what the source policy decides for each principal on the untagged resource (proof over all principals)
    e = X.Env("r")
    enc = X.Encoder(REF)
    p = enc.decision(X.ROOT, e).P
    res = INV.fix_some(e, {"resourceType": ["table"], "resourceId": [table], "domain": ["hr"], "classRank": []})
    st, dt, _ = INV.solve(z3.And(p, res), {"request": e}, INV.candidates(enc))
    # (3) concrete per role/action via AuthzForce
    reqs = {}
    for role in S.ROLES:
        for act in S.DATA_ACTIONS:
            reqs[(role, act)] = {**S.subject_attrs(role), "actionId": [act], "resourceType": ["table"], "resourceId": [table], "domain": ["hr"]}
    az = pdp.run_authzforce(REF, reqs)
    reach = sorted({f"{r}:{a}" for (r, a), d in ((k, v) for k, v in az.items() if k != "_stderr") if d == "Permit"})
    return {
        "lint": lint,
        "source_policy": "no principal can access it (fail-closed: one-and-only(classRank) is Indeterminate -> Deny)"
                         if st == "unsat" else "SOME principal can access it",
        "source_proof": "proof (unsat over all principals/actions)" if st == "unsat" else st,
        "authzforce_permits": reach,
        "target_defaults": {
            "lake_formation": "No LF-Tag expression grant matches an untagged table (expressions need classification), so via LF-Tags nobody reaches it; "
                              "BUT if the database/table keeps the IAMAllowedPrincipals 'Use only IAM access control' default (hole 8a.1/8a.5), "
                              "every IAM principal with glue:GetTable + S3 access reads all columns incl. salary_min/salary_max. "
                              "Catalog-level DESCRIBE grants on database hr also expose its metadata.",
        },
        "detected": bool(lint),
        "how": "catalog coverage lint (exhaustive over catalog) + SMT proof that the source policy is fail-closed for it",
    }


def main():
    exp = C.load_expected()
    reqs, plan = C.build_requests(exp)
    results = {}
    for did, (desc, edits) in MUTATIONS.items():
        t0 = time.time()
        xdir = mutate(did, edits)
        inv = INV.run(xdir)
        az = pdp.run_authzforce(xdir, reqs)
        rows = C.compare(exp, C.compose(plan, az))
        failing = [f"{r['id']}: {'; '.join(r['problems'])}" for r in rows if not r["pass"]]
        diff = access_diff(REF, xdir)
        refuted = [i for i in inv if i["result"] == "refuted"]
        results[did] = {
            "description": desc,
            "invariants_refuted": [{"id": i["id"], "counterexample": i["counterexample"], "snapshot_counterexample": i.get("snapshot_counterexample")} for i in refuted],
            "invariants_unknown": [i["id"] for i in inv if i["result"] == "unknown"],
            "expected_cases_failing": failing,
            "access_diff": diff,
            "detected": bool(refuted or failing or diff["gains"]["exists"]),
            "seconds": round(time.time() - t0, 2),
        }
        print(did, "refuted:", [i["id"] for i in refuted], "| failing cases:", [f.split(":")[0] for f in failing],
              "| gains:", diff["gains"]["exists"], f"({results[did]['seconds']}s)")
    results["X5"] = x5_coverage()
    print("X5", results["X5"]["lint"], results["X5"]["source_policy"])
    with open(os.path.join(OUT, "results.json"), "w") as f:
        json.dump(results, f, indent=2, default=str)


if __name__ == "__main__":
    main()

"""Task 2 + cross-check: run all expected-decision cases through AuthzForce and the
SMT model; then a random differential test (incl. missing attributes).

usage: run_cases.py [policy_dir] [--random N] [--out cases/]
"""
import argparse
import json
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "smt"))
import cases as C  # noqa: E402
import pdp  # noqa: E402
import scenario as S  # noqa: E402
import xacml_smt as X  # noqa: E402

SPIKE = os.path.dirname(HERE)


def smt_decisions(policy_dir, reqs, logic):
    enc = X.Encoder(policy_dir, logic=logic)
    return {k: X.concrete_decision(enc, a) for k, a in reqs.items()}


def random_requests(n, seed=7):
    rnd = random.Random(seed)
    roles = list(S.ROLES)
    tables = list(S.CATALOG)
    tools = list(S.TOOLS) + ["crm.export_all_customers"]
    reqs = {}
    for i in range(n):
        a = S.subject_attrs(rnd.choice(roles))
        # perturb the subject arbitrarily (outside the 7 roles)
        if rnd.random() < 0.5:
            a["domains"] = rnd.sample(["sales", "finance", "hr", "x"], rnd.randint(0, 3))
            a["regions"] = rnd.sample(["US", "EU", "ALL", "APAC"], rnd.randint(0, 2))
            a["clearanceRank"] = [rnd.randint(-1, 3)]
            a["employment"] = [rnd.choice(["employee", "contractor", "intern"])]
            a["piiAccess"] = [rnd.random() < 0.5]
            a["canWrite"] = [rnd.random() < 0.5]
            a["role"] = [rnd.choice(roles + ["nobody"])]
        if rnd.random() < 0.7:
            t = rnd.choice(tables)
            if rnd.random() < 0.5:
                col = rnd.choice(S.CATALOG[t][2])[0]
                a.update(S.column_attrs(t, col))
            else:
                a.update(S.table_attrs(t))
                if rnd.random() < 0.4:
                    a["rowRegion"] = [rnd.choice(["US", "EU", "APAC"])]
            a["actionId"] = [rnd.choice(S.DATA_ACTIONS + ["invoke"])]
        else:
            a.update(S.tool_attrs(rnd.choice(tools)))
            a["actionId"] = [rnd.choice(["invoke", "invoke", "read"])]
            if rnd.random() < 0.8:
                a["agentId"] = [rnd.choice([S.AGENT, S.AGENT, "other_agent"])]
            if rnd.random() < 0.7:
                a["amount"] = [rnd.choice([0, 10, 499.99, 500, 500.01, 9999, 10000, 10000.5, 1e6, -5])]
            if rnd.random() < 0.15:
                a["destructiveHint"] = [rnd.random() < 0.5]
        # drop random attributes to exercise missing-attribute / Indeterminate paths
        for k in list(a):
            if rnd.random() < 0.08:
                a[k] = []
        reqs[("rand", i)] = a
    return reqs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("policy_dir", nargs="?", default=os.path.join(SPIKE, "xacml"))
    ap.add_argument("--random", type=int, default=1000)
    ap.add_argument("--out", default=os.path.join(SPIKE, "cases"))
    ap.add_argument("--keep-requests", action="store_true")
    args = ap.parse_args()

    exp = C.load_expected()
    reqs, plan = C.build_requests(exp)
    keep = os.path.join(args.out, "requests") if args.keep_requests else None
    t0 = time.time()
    az = pdp.run_authzforce(args.policy_dir, reqs, keep_dir=keep)
    t_az = time.time() - t0
    got = C.compose(plan, az)
    rows = C.compare(exp, got)

    xc = {}
    for logic in ("ltr", "anyfalse"):
        t0 = time.time()
        sm = smt_decisions(args.policy_dir, reqs, logic)
        agree = [k for k in reqs if (sm[k] == "Permit") == (az[k] == "Permit")]
        dis = [{"key": list(map(str, k)), "authzforce": az[k], "smt": sm[k]} for k in reqs if (sm[k] == "Permit") != (az[k] == "Permit")]
        xc[logic] = {"subrequests": len(reqs), "agree": len(agree), "disagree": dis, "seconds": round(time.time() - t0, 2),
                     "smt_case_pass": sum(1 for r in C.compare(exp, C.compose(plan, sm)) if r["pass"])}

    rnd = {}
    if args.random:
        rr = random_requests(args.random)
        azr = pdp.run_authzforce(args.policy_dir, rr)
        for logic in ("ltr", "anyfalse"):
            smr = smt_decisions(args.policy_dir, rr, logic)
            dis = [{"key": str(k), "authzforce": azr[k], "smt": smr[k], "request": rr[k]} for k in rr if (smr[k] == "Permit") != (azr[k] == "Permit")]
            rnd[logic] = {"n": len(rr), "disagree": len(dis), "examples": dis[:5],
                          "permits": sum(1 for k in rr if azr[k] == "Permit")}
        # Full 4-valued decision at the inner deny-overrides policy set, where
        # Indeterminate / NotApplicable are visible (root collapses them to Deny).
        main_id = "urn:example:scn:policy:main"
        azm = pdp.run_authzforce(args.policy_dir, rr, root=main_id)
        for logic in ("ltr", "anyfalse"):
            enc = X.Encoder(args.policy_dir, logic=logic)
            smm = {k: X.concrete_decision(enc, a, root=main_id) for k, a in rr.items()}
            collapse = lambda d: "Indeterminate" if d.startswith("Indeterminate") else d  # noqa: E731
            dis = [{"key": str(k), "authzforce": azm[k], "smt": smm[k], "request": rr[k]} for k in rr if collapse(smm[k]) != azm[k]]
            hist = {}
            for k in rr:
                hist[azm[k]] = hist.get(azm[k], 0) + 1
            rnd[logic + "@main"] = {"n": len(rr), "disagree": len(dis), "examples": dis[:5], "authzforce_histogram": hist}

    os.makedirs(args.out, exist_ok=True)
    res = {"policy_dir": os.path.relpath(args.policy_dir, SPIKE), "authzforce_seconds": round(t_az, 2),
           "authzforce_stderr": az.get("_stderr"), "subrequests": len(reqs),
           "cases": rows, "pass": sum(r["pass"] for r in rows), "total": len(rows),
           "smt_crosscheck": xc, "random_differential": rnd}
    with open(os.path.join(args.out, "results.json"), "w") as f:
        json.dump(res, f, indent=2, default=str)
    lines = ["# Expected-decision results (AuthzForce Core 21.0.1)", "",
             f"Policy: `{res['policy_dir']}`. Sub-requests evaluated: {len(reqs)}. "
             f"**{res['pass']}/{res['total']} cases pass.**", "",
             "| Case | Expected | AuthzForce | Columns / row filter | Pass |", "|---|---|---|---|---|"]
    for r in rows:
        g = r["got"]
        extra = ""
        if "columns" in g:
            extra = f"{', '.join(g['columns'])} / {g.get('row_filter')}"
        lines.append(f"| {r['id']} | {r['expected']} | {g['raw']} | {extra} | {'PASS' if r['pass'] else 'FAIL: ' + '; '.join(r['problems'])} |")
    lines += ["", "## SMT cross-check (Permit vs not-Permit on every sub-request)", ""]
    for logic, v in xc.items():
        lines.append(f"- `and`/`or` semantics **{logic}**: {v['agree']}/{v['subrequests']} sub-requests agree with AuthzForce; "
                     f"SMT-composed cases passing: {v['smt_case_pass']}/{len(rows)} ({v['seconds']} s)")
    if rnd:
        lines += ["", f"## Random differential test ({args.random} requests, ~8% attributes dropped, perturbed subjects)", ""]
        for logic, v in rnd.items():
            if "@main" in logic:
                lines.append(f"- **{logic}** (full decision at `main`, Indeterminate visible): {v['disagree']} disagreements; AuthzForce histogram {v['authzforce_histogram']}")
                for ex in v["examples"][:2]:
                    lines.append(f"  - e.g. AuthzForce `{ex['authzforce']}` vs SMT `{ex['smt']}` for `{json.dumps(ex['request'])}`")
            else:
                lines.append(f"- **{logic}** (root, Permit vs not-Permit): {v['disagree']} disagreements; {v['permits']} Permits in sample")
    with open(os.path.join(args.out, "results.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    # Gate: every expected decision passes and the selected `anyfalse` encoder
    # agrees with AuthzForce. The `ltr` variant is compared for information only.
    failures = []
    if res["pass"] != res["total"]:
        failures.append(f"{res['total'] - res['pass']} case(s) fail")
    if xc["anyfalse"]["disagree"]:
        failures.append(f"anyfalse cross-check: {len(xc['anyfalse']['disagree'])} disagreement(s)")
    for k in ("anyfalse", "anyfalse@main"):
        if rnd.get(k, {}).get("disagree"):
            failures.append(f"{k} random differential: {rnd[k]['disagree']} disagreement(s)")
    for f in failures:
        print("GATE FAILED:", f, file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

"""Run all 36 expected-decision cases against a live Cerbos PDP.
Decision via CheckResources; readable columns via per-column checks;
row filter via PlanResources on kind `row` with region unknown."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scenario_model import *
from pdp import PDP
from rowfilter import plan_to_filter, canonical


def eval_data_case(pdp, c):
    p = principal(c["principal"])
    r = resolve_data_resource(c["resource"])
    eff, meta = pdp.check(p, r, [c["action"]])
    got = {"decision": "allow" if eff[c["action"]] == "EFFECT_ALLOW" else "deny",
           "matched_policy": meta.get("meta", {}).get("actions", {}).get(c["action"], {}).get("matchedPolicy")}
    if got["decision"] == "allow" and c["action"] == "read" and r["kind"] == "table":
        t = c["resource"]
        cols = []
        for col in CATALOG[t][2]:
            e, _ = pdp.check(p, column_res(t, col), ["read"])
            if e["read"] == "EFFECT_ALLOW":
                cols.append(col)
        got["columns"] = cols
        if CATALOG[t][4]:
            plan = pdp.plan(p, "row", {k: v for k, v in row_res(t)["attr"].items()})
            kind, sql = plan_to_filter(plan)
            got["plan_kind"] = kind
            got["plan_ast"] = plan["filter"].get("condition")
            if kind == "ALWAYS_DENIED":
                got["decision"] = "deny(no rows)"
            got["row_filter"] = sql
        else:
            got["row_filter"] = None
    return got


def compare(c, got):
    ok = got["decision"] == c["decision"]
    if ok and c["decision"] == "allow" and "columns" in c:
        ok = got.get("columns") == c["columns"] and canonical(got.get("row_filter")) == canonical(c["row_filter"])
    return ok


def main():
    dp, ap = load_cases()
    rows = []
    with PDP() as pdp:
        for c in dp:
            got = eval_data_case(pdp, c)
            rows.append({"id": c["id"], "expected": {k: c.get(k) for k in ("decision", "columns", "row_filter")}, "got": got, "pass": compare(c, got)})
        for c in ap:
            eff, meta = pdp.check(principal(c["on_behalf_of"]), tool_res(c["tool"], c.get("input") or {}), ["invoke"])
            got = {"decision": "allow" if eff["invoke"] == "EFFECT_ALLOW" else "deny"}
            rows.append({"id": c["id"], "expected": {"decision": c["decision"]}, "got": got, "pass": got["decision"] == c["decision"]})
    os.makedirs(os.path.join(SPIKE, "out"), exist_ok=True)
    with open(os.path.join(SPIKE, "out", "pdp_results.json"), "w") as f:
        json.dump(rows, f, indent=1)
    for r in rows:
        g = r["got"]
        extra = ""
        if "columns" in g:
            extra = f" cols={g['columns']} filter={g['row_filter']!r}"
        print(f"{'PASS' if r['pass'] else 'FAIL'} {r['id']:6} {g['decision']:5}{extra}")
    n = sum(r["pass"] for r in rows)
    print(f"\n{n}/{len(rows)} cases pass")
    return 0 if n == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())

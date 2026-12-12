"""Run all expected-decisions.yaml cases through OPA (REST data + compile API).

Usage: python tests/run_cases.py [policy_dir] [--quiet]
Writes out/cases.json (unless a non-default policy dir is used) and exits 1 on
any mismatch.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import spike  # noqa: E402


def evaluate(opa: spike.Opa) -> list[dict]:
    exp = spike.expected_cases()
    results = []
    for c in exp["data_plane"]:
        inp = spike.data_input(c)
        r = opa.data("authz/data_plane", inp)
        got = {"decision": "allow" if r.get("allow") else "deny"}
        if got["decision"] == "allow" and c["action"] == "read" and inp["resource"]["kind"] == "table":
            got["columns"] = sorted(r.get("columns", []))
            sql = opa.sql_filter("authz/data_plane/row_ok", inp, ["input.row"])
            got["sql"] = sql.get("result", {}).get("query", sql)
            got["row_filter"] = spike.normalize_sql(got["sql"]) if isinstance(got["sql"], str) else "ERROR"
        ok = got["decision"] == c["decision"]
        if ok and "columns" in c:
            ok = got.get("columns") == sorted(c["columns"]) and got.get("row_filter") == c["row_filter"]
        results.append({"id": c["id"], "plane": "data", "input": inp, "expected": {k: c.get(k) for k in ("decision", "columns", "row_filter") if k in c}, "got": got, "pass": ok})
    for c in exp["agent_plane"]:
        inp = spike.agent_input(c)
        r = opa.data("authz/agent", inp)
        got = {"decision": "allow" if r.get("allow") else "deny"}
        results.append({"id": c["id"], "plane": "agent", "input": inp, "expected": {"decision": c["decision"]}, "got": got, "pass": got["decision"] == c["decision"]})
    return results


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    policy = Path(args[0]) if args else spike.POLICY
    with spike.opa_server(policy) as opa:
        results = evaluate(opa)
    if policy == spike.POLICY:
        spike.OUT.mkdir(exist_ok=True)
        (spike.OUT / "cases.json").write_text(json.dumps(results, indent=2))
    if "--quiet" not in sys.argv:
        for r in results:
            extra = ""
            if "columns" in r["got"]:
                extra = f" cols={r['got']['columns']} rows={r['got']['row_filter']!r} sql={r['got']['sql']!r}"
            print(f"{'PASS' if r['pass'] else 'FAIL'} {r['id']:6} {r['got']['decision']:5}{extra}")
    n = sum(r["pass"] for r in results)
    print(f"{n}/{len(results)} cases pass")
    return 0 if n == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())

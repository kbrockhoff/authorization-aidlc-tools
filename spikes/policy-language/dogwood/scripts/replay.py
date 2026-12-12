#!/usr/bin/env python3
"""Replay event traces through the Dogwood reference evaluator
(`dogwood replay`, Lean-specified semantics) and compare each refund /
delete verdict with the expected one.

The trace format cannot carry Cedar entity tags, so the AgentCore-shaped
policy (JWT claims as tags) is mechanically rewritten for replay only:
  principal.hasTag("role") -> principal has role
  principal.getTag("role") -> principal.role
  schema: `tags String`    -> `role?: String`
Lowering and SymCC (verify.py) run on the unmodified source.

Each trace file is ONE session: AgentCore scopes temporal history to the
caller-supplied session id, so a new trace file models a new session.

Usage: replay.py [--json OUT]   exit 0 iff every expected verdict matches;
       exit 1 on a verdict mismatch only; exit 2 if any trace failed to run
"""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DW = os.environ.get("DOGWOOD", str(ROOT / ".tools" / "bin" / "dogwood"))
OUT = ROOT / "out"
TR = ROOT / "traces"


def replay_variant(src):
    pol = Path(src).read_text()
    pol = pol.replace('principal.hasTag("role")', "principal has role").replace('principal.getTag("role")', "principal.role")
    sch = (ROOT / "policy" / "schema.cedarschema").read_text()
    sch = sch.replace("entity OAuthUser = { id: String } tags String;", "entity OAuthUser = { id: String, role?: String };")
    OUT.mkdir(exist_ok=True)
    (OUT / "replay_policies.dw").write_text(pol)
    (OUT / "replay_schema.cedarschema").write_text(sch)


class Trace:
    def __init__(self, user, role):
        self.user, self.role, self.lines, self.expect, self.n = user, role, [], {}, 0

    def call(self, ts, tool, inp, expect=None, respond=True):
        """A request event (decided by the policy) and, when allowed and
        respond=True, the tool's response one tick later."""
        self.n += 1
        rid = f"r{self.n}"
        p = f'AgentCore::OAuthUser::"{self.user}"'
        g = 'AgentCore::Gateway::"gw"'
        ent = f'{p}: {{ id: "{self.user}", role: "{self.role}" }}'
        now = f'datetime("{1970 + 0}-01-01T{ts // 3600:02d}:{ts % 3600 // 60:02d}:{ts % 60:02d}Z")'
        self.lines.append(f'@{ts} scope(principal: {p}, resource: {g}) entities({ent}) '
                          f'request_context(input: {inp}, system: {{ now: {now} }}) '
                          f'AgentCore::Action::"{tool}"::request(input: {inp}, callerPrincipal: {p}, '
                          f'callerResource: {g}, requestId: "{rid}")')
        if expect:
            self.expect[ts] = (tool, inp, expect)
        if respond and expect != "DENY":
            self.lines.append(f'@{ts + 1} scope(principal: {p}, resource: {g}) '
                              f'AgentCore::Action::"{tool}"::response(input: {inp}, callerPrincipal: {p}, '
                              f'callerResource: {g}, requestId: "{rid}")')
        return self


def lookup(t, ts):
    return t.call(ts, "crm___lookup_customer", '{ customer_id: "c1" }', "ALLOW")


def refund(t, ts, cents, expect):
    return t.call(ts, "crm___issue_refund", f'{{ order_id: "o{ts}", amountCents: {cents} }}', expect)


def scenarios():
    S = {}
    # T1 prerequisite
    t = Trace("alice", "sales_analyst_us")
    refund(t, 0, 20000, "DENY")                 # no lookup yet
    lookup(t, 10)
    refund(t, 20, 20000, "ALLOW")               # lookup 10 s ago
    refund(t, 30, 60000, "DENY")                # over the sales bound (A2, not temporal)
    refund(t, 3700, 20000, "DENY")              # lookup is now > 1 h old
    S["t1_prerequisite"] = (t, "T1: refund only within 1h of a successful lookup")
    # T2 rate limit (current attempt counts)
    t = Trace("alice", "sales_analyst_us")
    lookup(t, 0)
    for i, e in enumerate(["ALLOW", "ALLOW", "ALLOW", "DENY"]):
        refund(t, 10 + 10 * i, 1000, e)
    refund(t, 400, 1000, "ALLOW")               # window slid: attempts at 10..40 are > 5 min old
    S["t2_rate"] = (t, "T2: at most 3 refund attempts in 5 minutes")
    # T2 bypass: the same user opens a NEW session (caller-chosen session id)
    t = Trace("alice", "sales_analyst_us")
    lookup(t, 50)
    refund(t, 60, 1000, "ALLOW")                # 5th refund in 5 minutes overall, but a fresh history
    S["t2_rate_new_session"] = (t, "T2 bypass: a fresh session starts with empty history")
    # T3 budget (sum over 24 h, current request counts)
    t = Trace("frank", "finance_analyst")
    lookup(t, 0)
    refund(t, 10, 600000, "ALLOW")
    refund(t, 700, 400000, "ALLOW")             # total 1,000,000: not > cap
    refund(t, 1400, 1, "DENY")                  # total 1,000,001
    S["t3_budget"] = (t, "T3: refunds in 24h may not exceed USD 10,000")
    # T3 regression: a denied NEGATIVE refund must not reduce the budget sum.
    # Requests spaced beyond the 5-minute rate window so T2 does not interfere.
    t = Trace("frank", "finance_analyst")
    lookup(t, 0)
    refund(t, 10, 600000, "ALLOW")
    refund(t, 700, -1000000, "DENY")            # negative amount: denied by A2
    lookup(t, 1300)
    refund(t, 1400, 1000000, "DENY")            # 1,600,000 of non-negative refunds
    S["t3_budget_negative"] = (t, "T3: denied negative refunds do not offset the budget")
    # Denied attempts still count (requests, not responses)
    t = Trace("bob", "sales_analyst_eu")
    lookup(t, 0)
    refund(t, 10, 90000, "DENY")                # over bound: denied, but recorded
    refund(t, 20, 90000, "DENY")
    refund(t, 30, 90000, "DENY")
    refund(t, 40, 100, "DENY")                  # 4th ATTEMPT in 5 min: rate limit trips
    S["t2_denied_attempts_count"] = (t, "T2 counts denied attempts too")
    # A3 is not temporal
    t = Trace("frank", "finance_analyst")
    lookup(t, 0)
    t.call(10, "crm___delete_customer", '{ customer_id: "c1" }', "DENY")
    S["a3_delete"] = (t, "A3: delete is always denied")
    return S


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    ap.add_argument("--policies", default=str(ROOT / "policy" / "policies.dw"))
    a = ap.parse_args()
    replay_variant(a.policies)
    TR.mkdir(exist_ok=True)
    out, fails, errors = [], 0, 0
    for name, (t, desc) in scenarios().items():
        f = TR / f"{name}.log"
        f.write_text("\n".join(t.lines) + "\n")
        try:
            r = subprocess.run([DW, "replay", "--policy-schema", OUT / "replay_schema.cedarschema", "--trace", f,
                                OUT / "replay_policies.dw"], capture_output=True, text=True)
        except OSError as e:
            print(f"ERROR {name}: cannot run {DW}: {e}")
            errors += 1
            continue
        verdicts = {int(m.group(1)): m.group(2) for m in re.finditer(r"^@(\d+) \(time point \d+\): (ALLOW|DENY)", r.stdout, re.M)}
        if r.returncode != 0 or not verdicts:
            print(f"ERROR {name}: {r.stdout[-800:]}{r.stderr[-800:]}")
            errors += 1
            continue
        print(f"{name}: {desc}")
        for ts, (tool, inp, exp) in sorted(t.expect.items()):
            got = verdicts.get(ts)
            ok = got == exp
            fails += not ok
            print(f"  {'PASS' if ok else 'FAIL'} @{ts:<5} {tool:22} {inp:42} expected {exp:5} got {got}")
            out.append({"trace": name, "ts": ts, "tool": tool, "input": inp, "expected": exp, "actual": got, "pass": ok})
    n = len(out)
    print(f"\n{n - fails}/{n} replayed verdicts match" + (f"; {errors} trace(s) failed to run" if errors else ""))
    if a.json:
        Path(a.json).write_text(json.dumps(out, indent=1) + "\n")
    sys.exit(2 if errors else 1 if fails else 0)


if __name__ == "__main__":
    main()

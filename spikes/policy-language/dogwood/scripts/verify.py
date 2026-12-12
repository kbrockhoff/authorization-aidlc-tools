#!/usr/bin/env python3
"""Lower the Cedar+Dogwood source with `dogwood lower` and analyse the
lowered Cedar with SymCC (cvc5). Every temporal block becomes a free
Bool context slot, so SymCC quantifies over ALL histories: a property
proved here holds whatever the session history is ("modulo history").

Also proves the fail-closed lowering for targets WITHOUT temporal
support (Lake Formation, Google, Keto, plain-Cedar AgentCore):
  temporal slot in a permit (positive)  -> false
  temporal slot in a forbid (positive)  -> true
  target  =>  source  (SymCC implies, all histories)
and shows the opposite (unsound) folding is refuted.

Also lints temporal polarity / session-reset sensitivity.

Usage: verify.py [--json OUT]   exit 0 iff all expected outcomes hold
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DW = os.environ.get("DOGWOOD", str(ROOT / ".tools" / "bin" / "dogwood"))
CT = ROOT.parent / "cedar" / ".tools" / "bin"
CEDAR, CVC5 = str(CT / "cedar"), str(CT / "cvc5")
OUT = ROOT / "out"
SRC = ROOT / "policy" / "policies.dw"
SCH = ROOT / "policy" / "schema.cedarschema"
NS = "AgentCore"


def lower():
    OUT.mkdir(exist_ok=True)
    for emit, f in (("cedar-policies", "lowered.cedar"), ("cedar-schema", "lowered.cedarschema")):
        r = subprocess.run([DW, "lower", "--policy-schema", SCH, "--emit", emit, SRC], capture_output=True, text=True)
        if r.returncode:
            raise SystemExit(r.stderr)
        (OUT / f).write_text(r.stdout)
    return (OUT / "lowered.cedar").read_text()


def rules(text):
    """[(id, effect, action, body, [slots])] from the lowered policy text."""
    out = []
    for m in re.finditer(r'@id\("([^"]+)"\)\s*(permit|forbid)\(principal, action == ([^,]+), resource\) when \{ (.*?) \};', text, re.S):
        rid, eff, act, body = m.groups()
        out.append((rid, eff, act, body, re.findall(r"context\.(policy_\d+__temporal_\d+)", body)))
    return out


def symcc(action, sub, *args, schema):
    cmd = [CEDAR, "symcc", "--cvc5-path", CVC5, "--principal-type", f"{NS}::OAuthUser", "--action", action,
           "--resource-type", f"{NS}::Gateway", "-s", str(schema), "--counterexample", sub, *map(str, args)]
    t0 = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True)
    o = (r.stdout + r.stderr).strip()
    st = "refuted" if "DOES NOT HOLD" in o else "proved" if "VERIFIED" in o else "error"
    cex = o.split("Counterexample found:", 1)[-1].strip() if st == "refuted" else None
    return {"status": st, "seconds": round(time.time() - t0, 3), "counterexample": cex,
            "raw": o if st == "error" else o.split("\n")[0]}


def write(name, text):
    p = OUT / name
    p.write_text(text)
    return p


def fold(text, rs, unsound=False):
    """Replace every temporal slot by the fail-closed constant for its rule's effect."""
    for rid, eff, act, body, slots in rs:
        for s in slots:
            val = (eff == "forbid")
            if unsound:
                val = not val
            text = text.replace(f"context.{s}", "true" if val else "false")
    return text


def lint(src_text):
    """Temporal polarity and session-reset lint over the .dw source."""
    findings = []
    for chunk in src_text.split('@id("')[1:]:
        m = re.match(r'([^"]+)"\)\s*(permit|forbid)(.*)', chunk, re.S)
        rid, eff, body = m.groups()
        for clause, tb in re.findall(r"(when|unless) temporal \{(.*?)\n\}", body, re.S):
            ops = re.findall(r"formerly|since|previous|count|sum", tb)
            positive = clause == "when"
            # monotone in history: formerly / count >= / sum >  (more history can only make it true)
            monotone = bool(re.search(r"formerly", tb)) and not re.search(r"!\s*[A-Za-z(]", tb)
            if not positive:
                findings.append({"rule": rid, "severity": "error", "code": "DW-POL-1",
                                 "msg": "temporal block under `unless`: polarity flips; write it as a positive `when temporal` in a forbid/permit"})
            if eff == "forbid" and positive and monotone:
                findings.append({"rule": rid, "severity": "warning", "code": "DW-SESSION-1",
                                 "msg": "history-monotone forbid (rate/budget cap): a new caller-chosen session id starts with empty history and lifts it. "
                                        "Not a security control unless the session id is server-assigned; enforce the cap elsewhere too."})
            if eff == "permit" and positive and monotone:
                findings.append({"rule": rid, "severity": "info", "code": "DW-SESSION-0",
                                 "msg": "history-monotone permit prerequisite: a session reset only removes access (fails closed)."})
            if re.search(r"(count|sum)[^;]*?where \(formerly within \d+[smhd] [^(]", tb):
                findings.append({"rule": rid, "severity": "error", "code": "DW-TP-1",
                                 "msg": "`tp(t)` is outside the `formerly` scope: `formerly within W E && tp(t)` parses as `(formerly E) && tp(t)`"})
            if len(ops) > 3:
                findings.append({"rule": rid, "severity": "error", "code": "DW-QUOTA-1", "msg": "AgentCore allows at most 3 temporal operators per policy"})
    return findings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    a = ap.parse_args()
    text = lower()
    rs = rules(text)
    lsch = OUT / "lowered.cedarschema"
    slots = {rid: s for rid, _, _, _, s in rs}
    ok = True
    res = {"lowered_rules": [{"id": r[0], "effect": r[1], "action": r[2], "temporal_slots": r[4]} for r in rs]}

    refund = f'{NS}::Action::"crm___issue_refund"'
    delete = f'{NS}::Action::"crm___delete_customer"'
    pre = " || ".join(f"context.{s}" for rid in ("A2.refund.sales", "A2.refund.finance") for s in slots[rid])
    caps = " && ".join(f"!context.{s}" for rid in ("T2.refund.rate", "T3.refund.budget") for s in slots[rid])
    env = 'permit (principal, action, resource) when { %s };\n'
    plan = [
        ("D1", "no agent can ever call delete_customer (I4), any history", delete, "always-denies", None),
        ("D2", "refund amount within the role bound (A2), any history", refund, "implies",
         env % '(principal.hasTag("role") && ((["sales_analyst_us","sales_analyst_eu"].contains(principal.getTag("role")) && context.input.amountCents >= 0 && context.input.amountCents <= 50000) || (principal.getTag("role") == "finance_analyst" && context.input.amountCents >= 0 && context.input.amountCents <= 1000000)))'),
        ("D3", "every allowed refund depends on the T1 lookup prerequisite (modulo history)", refund, "implies", env % pre),
        ("D4", "every allowed refund has the T2 rate and T3 budget slots false (modulo history)", refund, "implies", env % caps),
    ]
    res["invariants"] = []
    for iid, desc, act, q, rhs in plan:
        if q == "always-denies":
            r = symcc(act, "always-denies", "--policies", OUT / "lowered.cedar", schema=lsch)
        else:
            r = symcc(act, "implies", "--policies1", OUT / "lowered.cedar", "--policies2", write(f"{iid}.cedar", rhs), schema=lsch)
        ok &= r["status"] == "proved"
        print(f"{iid} {r['status']:8} {desc}")
        res["invariants"].append({"id": iid, "property": desc, **r})

    # Fail-closed folding for targets without temporal support
    folded = write("folded_failclosed.cedar", fold(text, rs))
    bad = write("folded_unsound.cedar", fold(text, rs, unsound=True))
    res["folding"] = []
    for name, f, want in (("fail-closed (permit slot=false, forbid slot=true)", folded, "proved"),
                          ("unsound (permit slot=true, forbid slot=false)", bad, "refuted")):
        r = symcc(refund, "implies", "--policies1", f, "--policies2", OUT / "lowered.cedar", schema=lsch)
        print(f"FOLD {r['status']:8} target=>source for refund, {name}  (expected {want})")
        ok &= r["status"] == want
        res["folding"].append({"folding": name, "expected": want, **r})
    # What the fail-closed target can still do: refunds become impossible
    r = symcc(refund, "always-denies", "--policies", folded, schema=lsch)
    print(f"FOLD {r['status']:8} fail-closed target always denies refund (completeness gap: A2 untranslatable)")
    res["folding"].append({"folding": "fail-closed always denies refund", **r})

    res["lint"] = lint(SRC.read_text())
    for f in res["lint"]:
        print(f"LINT {f['severity']:7} {f['code']:12} {f['rule']}: {f['msg']}")
    tp1 = lint((ROOT / "defects" / "TP1" / "policies.dw").read_text())
    caught = [f for f in tp1 if f["code"] == "DW-TP-1"]
    print(f"LINT on seeded defect TP1: {len(caught)} DW-TP-1 finding(s) (expected 2)")
    ok &= len(caught) == 2
    res["lint_TP1"] = tp1
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1) + "\n")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()

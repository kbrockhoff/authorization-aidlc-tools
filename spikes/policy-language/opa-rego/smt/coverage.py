"""Coverage check (G3 'resources with no governing policy', hole class 8a.5).

For every catalog table:
  * structural: the governing attributes (domain, classification) are present
    and in their enums;
  * SMT (untyped mode, principal symbolic): can ANY principal read/describe
    it? If not, it is governed only by default deny (P8) - a coverage gap
    that the target defaults may resolve differently;
  * exhaustive (OPA): which catalog principals can read it.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import z3

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harness  # noqa: E402
from harness import spike  # noqa: E402
from rego2smt import Context  # noqa: E402

ENUMS = {"domain": {"sales", "finance", "hr"}, "classification": {"public", "internal", "confidential"}}


def coverage(policy_dir: Path, catalog: dict, opa=None) -> list[dict]:
    prog = harness.program(policy_dir)
    prog.data = catalog
    out = []
    for name, t in catalog["catalog"]["tables"].items():
        rec = {"table": name, "findings": []}
        for k, allowed in ENUMS.items():
            if k not in t:
                rec["findings"].append(f"missing governing attribute `{k}`")
            elif t[k] not in allowed:
                rec["findings"].append(f"`{k}` = {t[k]!r} not in {sorted(allowed)}")
        ctx = Context(prog, mode="untyped", schema=harness.SCHEMAS["authz.data_plane"])
        allow = ctx.rule_value("authz.data_plane", "allow").ok()
        pins = harness.pin(ctx, "input.resource", {k: v for k, v in t.items() if k != "columns"})
        act = ctx.input.child("action")
        s = z3.Solver()
        s.add(*ctx.constraints, *pins, allow, act.dv, act.tyv == 3,
              z3.Or(act.sv == z3.StringVal("read"), act.sv == z3.StringVal("describe")))
        rec["any_principal_can_read (smt)"] = s.check() == z3.sat
        if not rec["any_principal_can_read (smt)"]:
            rec["findings"].append("no principal can read or describe it: governed only by default deny (P8)")
        if opa is not None:
            rec["catalog_principals_can_read (exhaustive)"] = sorted(
                p for p, attrs in catalog["principals"].items()
                if opa.data("authz/data_plane", {"principal": attrs, "action": "read",
                                                 "resource": {k: v for k, v in t.items()}}).get("allow"))
        out.append(rec)
    return out


if __name__ == "__main__":
    cat = json.loads(Path(sys.argv[1]).read_text()) if len(sys.argv) > 1 else spike.CATALOG
    with spike.opa_server(spike.POLICY, Path(sys.argv[1]) if len(sys.argv) > 1 else spike.CATALOG_FILE) as opa:
        for r in coverage(spike.POLICY, cat, opa):
            print(json.dumps(r))

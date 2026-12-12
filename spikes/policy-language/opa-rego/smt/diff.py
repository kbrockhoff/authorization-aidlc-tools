"""Access diff (G6) and equivalence between two versions of the policy.

Both versions are encoded over the SAME symbolic input (shared Z3 variable
names), and Z3 searches for an input where the decisions differ. `gains` =
allowed by B but not A; `losses` = allowed by A but not B. unsat on both means
the two versions are proved equivalent for that decision.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import z3

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harness  # noqa: E402
from harness import spike  # noqa: E402
from rego2smt import Context, Unsupported  # noqa: E402


def diff(dir_a: Path, dir_b: Path, pkg: str, mode: str = "schema") -> dict:
    pa, pb = harness.program(dir_a), harness.program(dir_b)
    ca = Context(pa, mode=mode, schema=harness.SCHEMAS[pkg])
    cb = Context(pb, mode=mode, schema=harness.SCHEMAS[pkg])
    try:
        aa = ca.rule_value(pkg, "allow").ok()
        ab = cb.rule_value(pkg, "allow").ok()
    except Unsupported as e:
        return {"package": pkg, "error": f"unsupported: {e}"}
    out = {"package": pkg, "mode": mode}
    inconclusive = []
    for label, cond in (("gains", z3.And(ab, z3.Not(aa))), ("losses", z3.And(aa, z3.Not(ab)))):
        s = z3.Solver()
        s.add(*ca.constraints, *cb.constraints, cond)
        examples = []
        r = s.check()
        if r == z3.unknown:  # neither a witness nor a proof of absence
            inconclusive.append(f"{label}: {s.reason_unknown()}")
        if r == z3.sat:  # one witness per direction
            m = harness.minimize(list(ca.nodes.values()) + list(cb.nodes.values()),
                                 [*ca.constraints, *cb.constraints, cond])
            # rebuild the input from the union of nodes both encodings created
            for p, n in cb.nodes.items():
                if p not in ca.nodes and "[" not in p:
                    parent = ca.nodes.get(p.rsplit(".", 1)[0])
                    if parent is not None:
                        parent.child(p.rsplit(".", 1)[1])
            cx = _clean(ca.model_to_json(m, "input", {"strings": harness.HINT_STRINGS}))
            examples.append(cx)
        out[label] = examples
    if inconclusive:
        out["error"] = "inconclusive: solver returned unknown (" + "; ".join(inconclusive) + ")"
        out["equivalent"] = None
    else:
        out["equivalent"] = not out["gains"] and not out["losses"]
    return out


def _clean(x):
    if isinstance(x, dict):
        return {k: _clean(v) for k, v in x.items() if repr(v) != "<missing>"}
    return x


if __name__ == "__main__":
    a, b = Path(sys.argv[1]), Path(sys.argv[2])
    for pkg in ("authz.data_plane", "authz.agent"):
        print(json.dumps(diff(a, b, pkg), indent=1))

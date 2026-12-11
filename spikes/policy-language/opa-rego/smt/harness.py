"""Glue between rego2smt and the scenario: pinning concrete inputs, solving,
counterexample extraction and replay against OPA."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import z3

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import spike  # noqa: E402
from rego2smt import (ARR, BOOL, NULL, NUM, OBJ, STR, Context, Program,  # noqa: E402
                      schema_paths)

SCHEMAS = {
    "authz.data_plane": schema_paths(json.loads((spike.ROOT / "schema" / "data-plane-input.json").read_text())),
    "authz.agent": schema_paths(json.loads((spike.ROOT / "schema" / "agent-plane-input.json").read_text())),
}

# Strings the policy compares against: used to materialise symbolic sets in
# counterexamples (a model's set is a function; we list its relevant members).
HINT_STRINGS = ["sales", "finance", "hr", "US", "EU", "ALL", "public", "internal", "confidential"]


def program(policy_dir: Path = spike.POLICY) -> Program:
    return Program(policy_dir, spike.CATALOG, spike.OPA)


def context(prog: Program, pkg: str, mode: str) -> Context:
    return Context(prog, mode=mode, schema=SCHEMAS[pkg])


def pin(ctx: Context, root: str, doc) -> list:
    """Constraints fixing every symbolic node under `root` to the JSON `doc`."""
    out = []
    for path, node in list(ctx.nodes.items()):
        if (path != root and not path.startswith(root + ".")) or "[" in path[len(root):]:
            continue
        try:
            v = _get(doc, path[len(root) + 1:] if path != root else "")
        except KeyError:
            out.append(z3.Not(node.dv))
            continue
        out.append(node.dv)
        out.append(_pin_value(node, v))
    return out


def _get(doc, rel: str):
    cur = doc
    if rel == "":
        return cur
    for p in rel.split("."):
        if not isinstance(cur, dict) or p not in cur:
            raise KeyError(rel)
        cur = cur[p]
    return cur


def _pin_value(node, v):
    if v is None:
        return node.tyv == NULL
    if isinstance(v, bool):
        return z3.And(node.tyv == BOOL, node.bv == v)
    if isinstance(v, (int, float)):
        return z3.And(node.tyv == NUM, node.nv == z3.RealVal(str(v)))
    if isinstance(v, str):
        return z3.And(node.tyv == STR, node.sv == z3.StringVal(v))
    if isinstance(v, list):
        arr = z3.K(z3.StringSort(), z3.BoolVal(False))
        for e in v:
            if isinstance(e, str):
                arr = z3.Store(arr, z3.StringVal(e), True)
        return z3.And(node.tyv == ARR, node.setv == arr)
    if isinstance(v, dict):
        arr = z3.K(z3.StringSort(), z3.BoolVal(False))
        for e in v.values():
            if isinstance(e, str):
                arr = z3.Store(arr, z3.StringVal(e), True)
        return z3.And(node.tyv == OBJ, node.setv == arr)
    raise ValueError(v)


def decide(ctx: Context, formula, pins: list) -> bool:
    """Evaluate a closed formula under pins; assert it is determined."""
    s = z3.Solver()
    s.add(*ctx.constraints, *pins)
    assert s.check() == z3.sat, "pinned input inconsistent with encoding"
    val = z3.is_true(s.model().eval(formula, model_completion=True))
    s.add(formula != val)
    if s.check() != z3.unsat:
        raise AssertionError("encoding does not determine the decision")
    return val


def prove(ctx: Context, claim, name: str, extra: list | None = None, timeout_ms: int = 60000):
    """Prove `claim` for all inputs satisfying ctx.constraints (+extra).
    Returns ('proved'|'refuted'|'unknown', model|None, smt2 text)."""
    s = z3.Solver()
    s.set("timeout", timeout_ms)
    s.add(*ctx.constraints, *(extra or []))
    s.add(z3.Not(claim))
    smt2 = s.to_smt2()
    r = s.check()
    if r == z3.unsat:
        return "proved", None, smt2
    if r == z3.sat:
        return "refuted", minimize(ctx.nodes.values(), [*ctx.constraints, *(extra or []), z3.Not(claim)]), smt2
    return "unknown", None, smt2


def counterexample(ctx: Context, m, roots=("input",)) -> dict:
    return {r: ctx.model_to_json(m, r, {"strings": HINT_STRINGS}) for r in roots}


def minimize(nodes, assertions, timeout_ms: int = 20000):
    """A smallest-looking model: prefer absent fields and small sets, so the
    counterexample an auditor reads contains only what matters."""
    o = z3.Optimize()
    o.set("timeout", timeout_ms)
    o.add(*assertions)
    for n in nodes:
        if "." in n.path:
            o.add_soft(z3.Not(n.dv), 1)
        for h in HINT_STRINGS:
            o.add_soft(z3.Not(z3.Select(n.setv, z3.StringVal(h))), 1)
    if o.check() == z3.sat:
        return o.model()
    s = z3.Solver()
    s.add(*assertions)
    s.check()
    return s.model()

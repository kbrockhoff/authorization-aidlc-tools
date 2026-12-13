"""Rounding-safe numeric bounds for AgentCore (authztools-c52; hole class 8b.11).

Measured on a live gateway (spikes/platform-probes/agentcore-decimal): a JSON
`number` tool argument is parsed as an IEEE-754 double and rounded half to
even to 4 places (`q`) for the policy, while the tool receives the unrounded
value `x`. So `amount <= 500.0` in a permit lets the tool see up to 500.00005.

The translator can only test `q`. Per comparison leaf, in negation normal
form, it emits:

| source | in a permit (implies the source) | in a forbid (implied by the source) |
|---|---|---|
| `x < c` | `q < c` | `q <= c` |
| `x <= c` | `q < c` (gap: [c - 0.00005, c] denied) | `q <= c` |
| `x > c` | `q > c` | `q >= c` |
| `x >= c` | `q > c` (gap: [c, c + 0.00005] denied) | `q >= c` |
| `x == c` | false (folded, reported) | `q == c` |
| `x != c` | `q != c` | true (folded, reported) |

`|c| >= 2^39` is rejected (the double's own error would exceed 0.00005).
A parameter declared *exact* (its inputs never carry more than 4 places)
keeps its comparisons unchanged; that is a trust-base assumption.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, cast

from authztools.ir.expr import FALSE, TRUE, And, Const, Folding, Not, Or, nnf, simplify
from authztools.ir.policy import CedarLeaf, Rule, read_policies

RANGE_LIMIT = Decimal(2**39)
_METHOD_OP = {"lessThan": "<", "lessThanOrEqual": "<=", "greaterThan": ">", "greaterThanOrEqual": ">="}
_OP_METHOD = {v: k for k, v in _METHOD_OP.items()}
_NEGATE = {"<": ">=", "<=": ">", ">": "<=", ">=": "<", "==": "!=", "!=": "=="}
_MIRROR = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}
PERMIT = {"<": "<", "<=": "<", ">": ">", ">=": ">", "==": None, "!=": "!="}
FORBID = {"<": "<=", "<=": "<=", ">": ">=", ">=": ">=", "==": "==", "!=": None}


class BoundsError(ValueError):
    """A rule cannot be made rounding-safe; it must not be emitted."""


@dataclass(frozen=True)
class Bound:
    """`context.input.<param> <op> decimal("<value>")`."""

    param: str
    op: str
    value: str

    def negated(self) -> Bound:
        return Bound(self.param, _NEGATE[self.op], self.value)

    @property
    def text(self) -> str:
        lhs, rhs = f"context.input.{self.param}", f'decimal("{self.value}")'
        if self.op in ("==", "!="):
            return f"({lhs} {self.op} {rhs})"
        return f"{lhs}.{_OP_METHOD[self.op]}({rhs})"


@dataclass(frozen=True)
class BoundChange:
    rule: str
    param: str
    source: str  # source comparison (in NNF)
    emitted: str  # emitted comparison, or "false" / "true" when folded
    gap: str | None  # completeness gap the change introduces, if any


@dataclass
class Tightened:
    rule: Rule
    condition: Any
    changes: list[BoundChange] = field(default_factory=list[BoundChange])
    foldings: list[Folding] = field(default_factory=list[Folding])
    exact_assumed: set[str] = field(default_factory=set[str])


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def _input_param(e: dict[str, Any]) -> str | None:
    """`context.input.<p>` -> p."""
    dot = _o(e.get("."))
    inner = _o(_o(dot.get("left")).get("."))
    if dot and inner.get("left") == {"Var": "context"} and inner.get("attr") == "input":
        return str(dot["attr"])
    return None


def _decimal_literal(e: dict[str, Any]) -> str | None:
    args = e.get("decimal")
    if isinstance(args, list) and len(cast("list[object]", args)) == 1:
        v = _o(cast("list[object]", args)[0]).get("Value")
        if isinstance(v, str):
            return v
    return None


def as_bound(leaf: CedarLeaf) -> Bound | None:
    e = leaf.ast
    for method, op in _METHOD_OP.items():
        args = e.get(method)
        if isinstance(args, list) and len(cast("list[object]", args)) == 2:
            a, b = (_o(x) for x in cast("list[object]", args))
            p, c = _input_param(a), _decimal_literal(b)
            if p is not None and c is not None:
                return Bound(p, op, c)
            p, c = _input_param(b), _decimal_literal(a)
            if p is not None and c is not None:
                return Bound(p, _MIRROR[op], c)
    for op in ("==", "!="):
        spec = _o(e.get(op))
        if spec:
            a, b = _o(spec.get("left")), _o(spec.get("right"))
            for x, y in ((a, b), (b, a)):
                p, c = _input_param(x), _decimal_literal(y)
                if p is not None and c is not None:
                    return Bound(p, op, c)
    return None


def _mentions_number_comparison(leaf: CedarLeaf) -> bool:
    """A leaf that compares a context.input value with a decimal but is not a plain bound."""
    return '"decimal":' in leaf.est and '"attr": "input"' in leaf.est


def tighten(rule: Rule, exact: Iterable[str] = ()) -> Tightened:
    """The rule's condition with every decimal bound on a tool argument made rounding-safe."""
    exact = set(exact)
    out = Tightened(rule=rule, condition=rule.condition)

    def lift(e: Any) -> Any:
        match e:
            case And(left=a, right=b):
                return And(lift(a), lift(b))
            case Or(left=a, right=b):
                return Or(lift(a), lift(b))
            case Not(arg=a):
                return Not(lift(a))
            case CedarLeaf():
                b = as_bound(e)
                if b is None and _mentions_number_comparison(e):
                    raise BoundsError(
                        f"{rule.id}: cannot make `{e.text}` rounding-safe (not a plain comparison of a "
                        "tool argument with a decimal literal)"
                    )
                return e if b is None else b
            case _:
                return e

    cond = nnf(lift(rule.condition), lambda leaf: leaf.negated() if isinstance(leaf, Bound) else Not(leaf))
    table = PERMIT if rule.effect == "permit" else FORBID

    def apply(e: Any) -> Any:
        match e:
            case And(left=a, right=b):
                return And(apply(a), apply(b))
            case Or(left=a, right=b):
                return Or(apply(a), apply(b))
            case Bound():
                if abs(Decimal(e.value)) >= RANGE_LIMIT:
                    raise BoundsError(
                        f"{rule.id}: bound {e.value} on {e.param}: |c| >= 2^39, where a double cannot "
                        "carry 4 decimal places exactly"
                    )
                if e.param in exact:
                    out.exact_assumed.add(e.param)
                    return e
                emitted = table[e.op]
                if emitted is None:
                    value = rule.effect == "forbid"
                    out.foldings.append(
                        Folding(rule.id, e.text, "exact comparison of a rounded number argument", value)
                    )
                    out.changes.append(BoundChange(rule.id, e.param, e.text, str(value).lower(), None))
                    return Const(value)
                if emitted == e.op:
                    return e
                new = Bound(e.param, emitted, e.value)
                gap = None
                if rule.effect == "permit":
                    side = "[c - 0.00005, c]" if e.op == "<=" else "[c, c + 0.00005]"
                    gap = f"{e.param} in {side.replace('c', e.value)} is denied, including {e.value}"
                out.changes.append(BoundChange(rule.id, e.param, e.text, new.text, gap))
                return new
            case _:
                return e

    out.condition = simplify(apply(cond))
    return out


# --------------------------------------------------------------------------- rendering


def render_condition(e: Any) -> str:
    match e:
        case And(left=a, right=b):
            return f"({render_condition(a)} && {render_condition(b)})"
        case Or(left=a, right=b):
            return f"({render_condition(a)} || {render_condition(b)})"
        case Not(arg=a):
            return f"!({render_condition(a)})"
        case Const(value=v):
            return "true" if v else "false"
        case Bound():
            return e.text
        case CedarLeaf():
            return e.text
        case _:
            raise ValueError(f"cannot render {e!r}")


def _uid(d: object) -> str:
    o = _o(d)
    return f"{o['type']}::{json.dumps(o['id'])}"


def _scope(var: str, s: dict[str, Any]) -> str:
    op = s.get("op")
    if op == "All":
        return var
    if op == "==":
        return f"{var} == {_uid(s['entity'])}"
    if op == "in":
        if "entities" in s:
            return f"{var} in [{', '.join(_uid(x) for x in cast('list[object]', s['entities']))}]"
        return f"{var} in {_uid(s['entity'])}"
    if op == "is":
        base = f"{var} is {s['entity_type']}"
        return f"{base} in {_uid(_o(s['in'])['entity'])}" if "in" in s else base
    raise ValueError(f"unsupported scope {s}")


def render_rule(t: Tightened) -> str:
    r = t.rule
    ann = "".join(f"@{k}({json.dumps(v)})\n" for k, v in r.annotations.items())
    scope = ", ".join(
        (_scope("principal", r.principal), _scope("action", r.action), _scope("resource", r.resource))
    )
    head = f"{r.effect} ({scope})"
    if t.condition == TRUE:
        return f"{ann}{head};"
    if t.condition == FALSE:
        return f"{ann}{head}\nwhen {{ false }};"
    return f"{ann}{head}\nwhen {{ {render_condition(t.condition)} }};"


@dataclass
class BoundsReport:
    policies: str
    rules: list[Tightened]

    @property
    def changes(self) -> list[BoundChange]:
        return [c for t in self.rules for c in t.changes]

    @property
    def foldings(self) -> list[Folding]:
        return [f for t in self.rules for f in t.foldings]

    @property
    def exact_assumed(self) -> set[str]:
        return {p for t in self.rules for p in t.exact_assumed}


def tighten_policies(est: dict[str, Any], exact: Iterable[str] = ()) -> BoundsReport:
    """Every rule of a policy set (Cedar JSON AST), rounding-safe, rendered back to Cedar."""
    rules = [tighten(r, exact) for r in read_policies(est)]
    return BoundsReport("\n\n".join(render_rule(t) for t in rules) + "\n", rules)


@dataclass(frozen=True)
class BoundFinding:
    code: str  # AC-BOUND-1 (hole class 8b.11)
    rule: str
    message: str


def lint_bounds(est: dict[str, Any], exact: Iterable[str] = ()) -> list[BoundFinding]:
    """Hole class 8b.11: an AgentCore policy set whose number-argument bounds are not rounding-safe.

    Every comparison the tightening would change is a finding: as written,
    AgentCore's rounding lets the tool receive values the bound excludes.
    """
    out: list[BoundFinding] = []
    for t in tighten_policies(est, exact).rules:
        for c in t.changes:
            out.append(
                BoundFinding(
                    "AC-BOUND-1",
                    c.rule,
                    f"`{c.source}` is not rounding-safe in a {t.rule.effect}: AgentCore rounds "
                    f"{c.param} to 4 places for the policy but passes the unrounded value to the tool; "
                    f"emit `{c.emitted}` or declare the parameter exact",
                )
            )
    return out

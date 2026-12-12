"""Cedar policies (JSON AST from `cedar translate-policy`) as IR rules.

A rule's condition is split at `&&`, `||` and `!` only; every other
subexpression is a `CedarLeaf` carrying its JSON AST and Cedar text.
`unless` clauses become `Not`. Translators classify leaves and use
`authztools.ir.expr` (`nnf`, `fold`) with the polarities computed here.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, cast

from authztools.ir.expr import TRUE, And, Not, Or, leaves

_BINOPS = {
    "==": "==",
    "!=": "!=",
    "<": "<",
    "<=": "<=",
    ">": ">",
    ">=": ">=",
    "in": "in",
    "&&": "&&",
    "||": "||",
    "+": "+",
    "-": "-",
    "*": "*",
}
_METHODS = (
    "contains",
    "containsAll",
    "containsAny",
    "lessThan",
    "lessThanOrEqual",
    "greaterThan",
    "greaterThanOrEqual",
    "hasTag",
    "getTag",
)


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def to_cedar(e: dict[str, Any], prefix: str = "") -> str | None:
    """Render a Cedar JSON-AST expression as Cedar text, or None if unsupported.

    `prefix` (e.g. "AgentCore::") is put in front of every entity type.
    """
    return _render(e, prefix)


def _render(e: dict[str, Any], prefix: str) -> str | None:
    if "Var" in e:
        return str(e["Var"])
    if "Value" in e:
        v: object = e["Value"]
        ent = _o(v).get("__entity")
        if ent is not None:
            return f"{prefix}{ent['type']}::{json.dumps(ent['id'])}"
        if isinstance(v, bool | int | str):
            return json.dumps(v)
        return None
    if "." in e:
        left = _render(_o(e["."]["left"]), prefix)
        return None if left is None else f"{left}.{e['.']['attr']}"
    if "has" in e:
        left = _render(_o(e["has"]["left"]), prefix)
        return None if left is None else f"({left} has {e['has']['attr']})"
    for op, sym in _BINOPS.items():
        if op in e:
            a, b = _render(_o(e[op]["left"]), prefix), _render(_o(e[op]["right"]), prefix)
            return None if a is None or b is None else f"({a} {sym} {b})"
    for m in _METHODS:
        if m in e:
            spec: object = e[m]
            if isinstance(spec, list):  # extension method: [receiver, *args]
                parts = [_render(_o(x), prefix) for x in cast("list[object]", spec)]
            else:
                parts = [
                    _render(_o(_o(spec).get("left")), prefix),
                    _render(_o(_o(spec).get("right")), prefix),
                ]
            if not parts or any(x is None for x in parts):
                return None
            texts = cast("list[str]", parts)
            return f"{texts[0]}.{m}({', '.join(texts[1:])})"
    if "!" in e:
        a = _render(_o(e["!"]["arg"]), prefix)
        return None if a is None else f"!({a})"
    if "neg" in e:
        a = _render(_o(e["neg"]["arg"]), prefix)
        return None if a is None else f"-({a})"
    if "Set" in e:
        items = [_render(_o(x), prefix) for x in cast("list[object]", e["Set"])]
        return None if any(x is None for x in items) else "[" + ", ".join(cast("list[str]", items)) + "]"
    for fn in ("decimal", "ip", "datetime", "duration"):
        if fn in e:
            args = cast("list[object]", e[fn])
            texts = [_render(_o(x), prefix) for x in args]
            return None if any(t is None for t in texts) else f"{fn}({', '.join(cast('list[str]', texts))})"
    return None


@dataclass(frozen=True)
class CedarLeaf:
    """A condition subexpression that is not `&&`, `||` or `!`."""

    est: str  # canonical JSON of the AST node (hashable)
    text: str  # Cedar text, or the JSON when it cannot be rendered

    @property
    def ast(self) -> dict[str, Any]:
        return cast("dict[str, Any]", json.loads(self.est))

    def reads(self, var: str) -> bool:
        return f'"Var": "{var}"' in self.est


def leaf(e: dict[str, Any]) -> CedarLeaf:
    est = json.dumps(e, sort_keys=True)
    return CedarLeaf(est, to_cedar(e) or est)


def condition(e: dict[str, Any]) -> Any:
    if "&&" in e:
        return And(condition(_o(e["&&"]["left"])), condition(_o(e["&&"]["right"])))
    if "||" in e:
        return Or(condition(_o(e["||"]["left"])), condition(_o(e["||"]["right"])))
    if "!" in e:
        return Not(condition(_o(e["!"]["arg"])))
    return leaf(e)


@dataclass(frozen=True)
class LeafUse:
    leaf: CedarLeaf
    negated: bool  # under an odd number of `!` (unless counts)
    permissive: bool  # making the leaf true can only widen access

    @property
    def fail_closed_value(self) -> bool:
        """The constant that replaces this occurrence if it is untranslatable."""
        return not self.permissive


@dataclass
class Rule:
    id: str
    effect: str  # permit | forbid
    principal: dict[str, Any]
    action: dict[str, Any]
    resource: dict[str, Any]
    condition: Any = TRUE
    annotations: dict[str, str] = field(default_factory=dict[str, str])

    def leaf_uses(self) -> Iterator[LeafUse]:
        for lf, neg in leaves(self.condition):
            yield LeafUse(lf, neg, permissive=(self.effect == "permit") != neg)


def read_policies(est: dict[str, Any]) -> list[Rule]:
    """IR rules from `cedar translate-policy` output, in source order."""
    out: list[Rule] = []
    for pid, raw in _o(est.get("staticPolicies")).items():
        p = _o(raw)
        ann = {str(k): str(v) for k, v in _o(p.get("annotations")).items()}
        cond: Any = TRUE
        for c in cast("list[dict[str, Any]]", p.get("conditions", [])):
            ce = condition(_o(c["body"]))
            if c["kind"] == "unless":
                ce = Not(ce)
            cond = ce if cond == TRUE else And(cond, ce)
        out.append(
            Rule(
                id=ann.get("id", pid),
                effect=str(p["effect"]),
                principal=_o(p.get("principal")),
                action=_o(p.get("action")),
                resource=_o(p.get("resource")),
                condition=cond,
                annotations=ann,
            )
        )
    return out

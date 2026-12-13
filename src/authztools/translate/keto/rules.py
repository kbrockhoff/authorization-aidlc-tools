"""Cedar JSON policy AST (`cedar translate-policy`) -> relation expressions."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, cast

from authztools.ir.expr import Folding, fold
from authztools.ir.policy import to_cedar
from authztools.translate.keto.encoding import Encoding
from authztools.translate.keto.model import (
    TRUE,
    And,
    Expr,
    Mat,
    Not,
    Or,
    Rel,
    TranslationError,
    Ttu,
    Untranslatable,
    simplify,
)


@dataclass(frozen=True)
class Rule:
    id: str
    effect: str  # permit | forbid
    scope: frozenset[tuple[str, str]]  # (namespace, action) pairs it applies to
    condition: Expr


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def _reads_var(e: object, var: str) -> bool:
    return f'"Var": "{var}"' in json.dumps(e)


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


class _Reader:
    def __init__(self, enc: Encoding, namespaces: frozenset[str], rule: str) -> None:
        self.enc = enc
        self.namespaces = namespaces
        self.rule = rule
        self.mats: list[Mat] = []

    def relationship(self, e: dict[str, Any]) -> Rel | Ttu | None:
        """`principal in resource.r` or `principal in resource.a.r`, checked against the schema."""
        if "in" not in e or e["in"]["left"] != {"Var": "principal"}:
            return None
        r = _o(e["in"]["right"])
        if "." not in r:
            return None
        attr, left = str(r["."]["attr"]), _o(r["."]["left"])
        if left == {"Var": "resource"}:
            if all(attr in self.enc.relations.get(ns, ()) for ns in self.namespaces):
                return Rel(attr)
            return None
        if "." in left and left["."]["left"] == {"Var": "resource"}:
            via = str(left["."]["attr"])
            targets = {self.enc.traversals.get(ns, {}).get(via) for ns in self.namespaces}
            if None not in targets and all(attr in self.enc.relations[cast("str", t)] for t in targets):
                return Ttu(via, attr)
        return None

    def has_relationship(self, e: dict[str, Any]) -> bool:
        if self.relationship(e) is not None:
            return True
        for op in ("&&", "||"):
            if op in e:
                return self.has_relationship(_o(e[op]["left"])) or self.has_relationship(_o(e[op]["right"]))
        return "!" in e and self.has_relationship(_o(e["!"]["arg"]))

    def read(self, e: dict[str, Any]) -> Expr:
        """Structure is kept down to the largest subtree with no relationship leaf."""
        rel = self.relationship(e)
        if rel is not None:
            return rel
        if self.has_relationship(e):
            if "&&" in e:
                return And(self.read(_o(e["&&"]["left"])), self.read(_o(e["&&"]["right"])))
            if "||" in e:
                return Or(self.read(_o(e["||"]["left"])), self.read(_o(e["||"]["right"])))
            if "!" in e:
                return Not(self.read(_o(e["!"]["arg"])))
        text = to_cedar(e)
        if text is None:
            return Untranslatable(json.dumps(e, sort_keys=True), "unsupported expression")
        if _reads_var(e, "context"):
            return Untranslatable(text, "reads request context")
        if _reads_var(e, "action"):
            # Materialised relations are per namespace, not per action: fold fail closed.
            return Untranslatable(text, "reads the action")
        name = f"m_{_slug(self.rule)}_{len(self.mats)}"
        m = Mat(name=name, expr=text, rule=self.rule)
        self.mats.append(m)
        return m


def _untranslatable(leaf: Any) -> tuple[str, str] | None:
    return (leaf.expr, leaf.reason) if isinstance(leaf, Untranslatable) else None


def _scope(p: dict[str, Any], enc: Encoding, rid: str) -> frozenset[tuple[str, str]]:
    pr = _o(p.get("principal"))
    if pr.get("op") not in ("All", "is") or (
        pr.get("op") == "is" and pr.get("entity_type") != enc.principal_type
    ):
        raise TranslationError(f"{rid}: principal scope {pr} is not supported for Keto")
    if "in" in pr:
        raise TranslationError(f"{rid}: principal scope `is ... in` is not supported for Keto")
    rs = _o(p.get("resource"))
    if rs.get("op") == "All":
        namespaces = set(enc.namespaces)
    elif rs.get("op") == "is" and "in" not in rs:
        namespaces = {str(rs["entity_type"])} & set(enc.namespaces)
    else:
        raise TranslationError(f"{rid}: resource scope {rs} is not supported for Keto")
    ac = _o(p.get("action"))
    op = ac.get("op")
    if op == "All":
        wanted: set[str] | None = None
    elif op == "==":
        wanted = {str(ac["entity"]["id"])}
    elif op == "in":
        targets = [ac["entity"]] if "entity" in ac else list(ac.get("entities", []))
        ids = {str(_o(t)["id"]) for t in targets}
        wanted = {a for a, gs in enc.action_groups.items() if a in ids or gs & ids}
    else:
        raise TranslationError(f"{rid}: action scope {ac} is not supported for Keto")
    return frozenset((ns, a) for ns in namespaces for a in enc.actions[ns] if wanted is None or a in wanted)


def read_rules(est: dict[str, Any], enc: Encoding) -> tuple[list[Rule], list[Mat], list[Folding]]:
    rules: list[Rule] = []
    mats: list[Mat] = []
    foldings: list[Folding] = []
    if _o(est.get("templates")) or est.get("templateLinks"):
        raise TranslationError("policy templates are not supported for Keto")
    for pid, raw in _o(est.get("staticPolicies")).items():
        p = _o(raw)
        rid = str(_o(p.get("annotations")).get("id", pid))
        effect = str(p["effect"])
        scope = _scope(p, enc, rid)
        reader = _Reader(enc, frozenset(ns for ns, _ in scope), rid)
        cond: Expr = TRUE
        for c in cast("list[dict[str, Any]]", p.get("conditions", [])):
            ce = reader.read(_o(c["body"]))
            if c["kind"] == "unless":
                ce = Not(ce)
            cond = ce if cond == TRUE else And(cond, ce)
        cond = simplify(fold(cond, effect, rid, _untranslatable, foldings))
        mats.extend(reader.mats)
        rules.append(Rule(id=rid, effect=effect, scope=scope, condition=cond))
    return rules, mats, foldings

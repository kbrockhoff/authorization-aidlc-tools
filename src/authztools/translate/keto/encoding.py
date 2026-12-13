"""The Cedar encoding of Zanzibar ReBAC that this translator reads, derived
from the schema (see tests/fixtures/rebac/schema.cedarschema):

- a `Userset` entity type; ids are `<Namespace>:<object>#<relation>`;
- resource types (those actions apply to) hold Userset-typed attributes,
  which become Keto relations, and may hold attributes typed as another
  resource type, which become traverse relations (one-hop tuple-to-userset);
- the principal type and its non-Userset ancestor types (groups) become
  namespaces; a group's members are relation `members`.

A future IR (authztools-nxp) replaces this schema convention with declared
userset relations and derivation rules.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, cast

from authztools.translate.keto.model import TranslationError

USERSET_TYPE = "Userset"
MEMBERS = "members"


@dataclass(frozen=True)
class Encoding:
    principal_type: str
    group_types: frozenset[str]
    # resource namespace -> Userset-typed attribute names (Keto relations)
    relations: dict[str, frozenset[str]]
    # resource namespace -> {via attribute: target resource namespace}
    traversals: dict[str, dict[str, str]]
    # resource namespace -> actions, in schema order
    actions: dict[str, tuple[str, ...]]
    # action -> action groups it is (transitively) in
    action_groups: dict[str, frozenset[str]] = field(default_factory=dict[str, frozenset[str]])

    @property
    def namespaces(self) -> tuple[str, ...]:
        return tuple(self.actions)


def _obj(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def from_schema_json(schema: dict[str, Any]) -> Encoding:
    if set(schema) != {""}:
        raise TranslationError("Keto translation supports only the empty Cedar namespace")
    body = _obj(schema[""])
    types = _obj(body.get("entityTypes"))
    actions = _obj(body.get("actions"))
    if USERSET_TYPE not in types:
        raise TranslationError(f"schema has no {USERSET_TYPE} entity type (ReBAC encoding)")

    principals: set[str] = set()
    per_ns: dict[str, list[str]] = {}
    for a, spec in actions.items():
        at = _obj(_obj(spec).get("appliesTo"))
        principals |= set(at.get("principalTypes", []))
        for rt in at.get("resourceTypes", []):
            per_ns.setdefault(rt, []).append(a)
    if len(principals) != 1:
        raise TranslationError(f"expected exactly one principal type, got {sorted(principals)}")
    principal = next(iter(principals))

    def entity_attrs(t: str) -> dict[str, str]:
        attrs = _obj(_obj(_obj(types.get(t)).get("shape")).get("attributes"))
        out: dict[str, str] = {}
        for name, a in attrs.items():
            ad = _obj(a)
            if ad.get("type") in ("Entity", "EntityOrCommon") and ad.get("name") in types:
                out[name] = str(ad["name"])
        return out

    groups: set[str] = set()
    frontier = [principal]
    while frontier:
        t = frontier.pop()
        for p in _obj(types.get(t)).get("memberOfTypes", []):
            if p != USERSET_TYPE and p not in groups and p != principal:
                groups.add(p)
                frontier.append(p)

    relations: dict[str, frozenset[str]] = {}
    traversals: dict[str, dict[str, str]] = {}
    for ns in per_ns:
        ea = entity_attrs(ns)
        relations[ns] = frozenset(n for n, t in ea.items() if t == USERSET_TYPE)
        traversals[ns] = {n: t for n, t in ea.items() if t in per_ns}
        clash = relations[ns] & {MEMBERS}
        if clash:
            raise TranslationError(f"{ns}: relation name {MEMBERS!r} is reserved for groups")

    groups_of: dict[str, frozenset[str]] = {}
    for a in actions:
        seen: set[str] = set()
        todo = [a]
        while todo:
            for m in _obj(actions.get(todo.pop())).get("memberOf", []):
                g = str(_obj(m).get("id"))
                if g not in seen:
                    seen.add(g)
                    todo.append(g)
        groups_of[a] = frozenset(seen)

    return Encoding(
        principal_type=principal,
        group_types=frozenset(groups),
        relations=relations,
        traversals=traversals,
        actions={ns: tuple(acts) for ns, acts in per_ns.items()},
        action_groups=groups_of,
    )

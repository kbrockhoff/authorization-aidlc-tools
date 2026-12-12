"""Relation tuples from a Cedar entity snapshot in the ReBAC encoding."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from typing import Any, cast

from authztools.translate.keto.encoding import MEMBERS, USERSET_TYPE, Encoding
from authztools.translate.keto.model import KetoTuple, SubjectSet, TranslationError


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def parse_userset_id(uid: str) -> SubjectSet:
    """`Document:spec#viewer` -> SubjectSet(Document, spec, viewer)."""
    ns, sep, rest = uid.partition(":")
    obj, sep2, rel = rest.rpartition("#")
    if not (sep and sep2 and ns and obj and rel):
        raise TranslationError(f"malformed {USERSET_TYPE} id {uid!r} (expected Namespace:object#relation)")
    return SubjectSet(ns, obj, rel)


def from_entities(entities: list[dict[str, Any]], enc: Encoding) -> list[KetoTuple]:
    """Tuples for every hierarchy edge and traverse attribute, unflattened."""
    out: set[KetoTuple] = set()
    for e in entities:
        uid = _o(e.get("uid"))
        typ, eid = str(uid.get("type")), str(uid.get("id"))

        def subject(typ: str = typ, eid: str = eid) -> tuple[str | None, SubjectSet | None]:
            if typ == enc.principal_type:
                return eid, None
            if typ in enc.group_types:
                return None, SubjectSet(typ, eid, MEMBERS)
            if typ == USERSET_TYPE:
                return None, parse_userset_id(eid)
            raise TranslationError(f"{typ}::{eid!r} cannot be a member of a group or userset")

        for p in cast("list[dict[str, Any]]", e.get("parents", [])):
            ptype, pid = str(p.get("type")), str(p.get("id"))
            sid, sset = subject()
            if ptype in enc.group_types:
                if typ != enc.principal_type and typ not in enc.group_types:
                    raise TranslationError(f"{typ}::{eid!r} in group {ptype}::{pid!r} is not supported")
                out.add(KetoTuple(ptype, pid, MEMBERS, sid, sset))
            elif ptype == USERSET_TYPE:
                node = parse_userset_id(pid)
                if node.relation not in enc.relations.get(node.namespace, frozenset()):
                    raise TranslationError(f"userset {pid!r} names no relation of {node.namespace}")
                out.add(KetoTuple(node.namespace, node.object, node.relation, sid, sset))
            else:
                raise TranslationError(f"unsupported parent {ptype}::{pid!r} of {typ}::{eid!r}")

        if typ in enc.actions:
            attrs = _o(e.get("attrs"))
            for rel in enc.relations[typ]:
                ref = _o(_o(attrs.get(rel)).get("__entity"))
                expected = f"{typ}:{eid}#{rel}"
                if ref.get("type") != USERSET_TYPE or ref.get("id") != expected:
                    raise TranslationError(
                        f"{typ}::{eid!r}.{rel} must be {USERSET_TYPE}::{expected!r} "
                        f"(ReBAC encoding), got {ref}"
                    )
            for via, target in enc.traversals[typ].items():
                if via not in attrs:  # optional attribute, e.g. a root folder's parent
                    continue
                ref = _o(_o(attrs.get(via)).get("__entity"))
                if ref.get("type") != target:
                    raise TranslationError(f"{typ}::{eid!r}.{via} must reference a {target}")
                out.add(KetoTuple(typ, eid, via, subject_set=SubjectSet(target, str(ref["id"]), "")))
    return sorted(out, key=KetoTuple.sort_key)


def members(tuples: Iterable[KetoTuple]) -> dict[SubjectSet, frozenset[str]]:
    """Subject ids that every userset node transitively contains (Keto `includes`)."""
    direct: dict[SubjectSet, set[str]] = defaultdict(set)
    nested: dict[SubjectSet, set[SubjectSet]] = defaultdict(set)
    for t in tuples:
        if t.subject_id is not None:
            direct[t.node].add(t.subject_id)
        elif t.subject_set is not None and t.subject_set.relation:
            nested[t.node].add(t.subject_set)
    memo: dict[SubjectSet, frozenset[str]] = {}

    def users(n: SubjectSet, stack: tuple[SubjectSet, ...] = ()) -> frozenset[str]:
        if n in memo:
            return memo[n]
        if n in stack:
            raise TranslationError(f"cycle in relationship data at {n}")
        acc = set(direct.get(n, ()))
        for c in nested.get(n, ()):
            acc |= users(c, (*stack, n))
        memo[n] = frozenset(acc)
        return memo[n]

    return {n: users(n) for n in {*direct, *nested}}


def flatten(tuples: Iterable[KetoTuple], relations: frozenset[str]) -> list[KetoTuple]:
    """Rewrite every tuple of `relations` to direct subject ids.

    Keto v26.2.0 fails OPEN when the read depth runs out under `!`
    (spike K4). A flattened relation answers in constant depth.
    """
    ts = list(tuples)
    closure = members(ts)
    out = {t for t in ts if t.relation not in relations}
    for t in ts:
        if t.relation in relations:
            if t.subject_set is not None and not t.subject_set.relation:
                raise TranslationError(f"traverse relation {t.relation!r} cannot be negated and flattened")
            for u in closure.get(t.node, frozenset()):
                out.add(KetoTuple(t.namespace, t.object, t.relation, subject_id=u))
    return sorted(out, key=KetoTuple.sort_key)

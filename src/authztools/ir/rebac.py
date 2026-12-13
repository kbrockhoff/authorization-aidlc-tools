"""ReBAC in the IR: userset relations and derivation rules (authztools-nxp).

Cedar encodes Zanzibar usersets as `Userset` entities (ids
`<Type>:<object>#<relation>`) held in Userset-typed attributes, and
relationships as hierarchy edges. Inheritance (a recursive
tuple-to-userset, such as folder viewers seeing documents) is a
`Userset`-in-`Userset` edge. Those edges are *derived* from a declared
rewrite, not hand-written:

```yaml
userset_type: Userset
relations:
  Folder:
    viewer: viewer | parent.viewer    # direct tuples, plus the parent folder's viewers
  Document:
    viewer: viewer | folder.viewer
    banned: banned                    # direct only: a ban is not inherited
```

A rewrite is a union of terms: the relation itself (direct tuples),
another relation of the same object (computed userset), or `attr.rel`
(tuple-to-userset through an entity-typed attribute). Cedar's hierarchy
is a union, so a rewrite that needs `&` or `!` (for example a ban on a
folder that blocks inheritance below it) cannot be expressed and is
rejected (REBAC-REWRITE).

Snapshot lint: REBAC-CYCLE (cyclic relationship data, which SymCC and
Keto traversal both assume away), REBAC-EDGE-UNDECLARED (a hand-written
Userset edge no rule derives), REBAC-EDGE-MISSING (a derived edge absent
from a materialised snapshot), REBAC-USERSET-MISMATCH (an object's
relation attribute does not name its own userset).
"""

from __future__ import annotations

import copy
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, cast

import yaml

USERSET_TYPE = "Userset"
Uid = tuple[str, str]


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    where: str
    message: str


@dataclass(frozen=True)
class Term:
    relation: str
    via: str | None = None  # attribute for tuple-to-userset


@dataclass(frozen=True)
class Rewrite:
    namespace: str
    relation: str
    terms: tuple[Term, ...]


@dataclass(frozen=True)
class Declarations:
    userset_type: str
    rewrites: dict[tuple[str, str], Rewrite]


class DeclarationError(ValueError):
    def __init__(self, findings: list[Finding]) -> None:
        super().__init__("; ".join(f"{f.code} {f.where}: {f.message}" for f in findings))
        self.findings = findings


# --------------------------------------------------------------------------- rewrite syntax

_TOKEN = re.compile(r"\s*(?:([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)|([|&!()]))")


def _parse_rewrite(text: str) -> tuple[list[Term], set[str]]:
    """Terms of a union, plus any non-union operators used (`&`, `!`)."""
    terms: list[Term] = []
    ops: set[str] = set()
    pos = 0
    text = text.strip()
    expect_term = True
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise ValueError(f"unexpected {text[pos : pos + 20]!r}")
        pos = m.end()
        name, op = m.group(1), m.group(2)
        if name:
            if not expect_term:
                raise ValueError(f"missing operator before {name!r}")
            via, _, rel = name.rpartition(".")
            terms.append(Term(rel, via or None))
            expect_term = False
        elif op in "&|":
            if expect_term:
                raise ValueError(f"missing term before {op!r}")
            if op == "&":
                ops.add("&")
            expect_term = True
        elif op == "!":
            ops.add("!")
        # parentheses only group; a union-only rewrite does not need them
    if expect_term:
        raise ValueError("rewrite ends without a term")
    return terms, ops


# --------------------------------------------------------------------------- schema view


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def _entity_attrs(schema: dict[str, Any]) -> dict[str, dict[str, str]]:
    """entity type -> {attribute: entity type it references}."""
    types = _o(_o(schema.get("")).get("entityTypes"))
    out: dict[str, dict[str, str]] = {}
    for t, spec in types.items():
        attrs = _o(_o(_o(spec).get("shape")).get("attributes"))
        out[t] = {
            a: str(_o(d)["name"])
            for a, d in attrs.items()
            if _o(d).get("type") in ("Entity", "EntityOrCommon") and _o(d).get("name") in types
        }
    return out


def load(text: str, schema: dict[str, Any]) -> Declarations:
    """Parse and validate declarations against the Cedar schema (JSON form).

    Raises DeclarationError with REBAC-REWRITE / REBAC-DECL findings.
    """
    try:
        doc = _o(yaml.safe_load(text))
    except yaml.YAMLError as e:
        raise DeclarationError([Finding("REBAC-DECL", "error", "file", f"invalid YAML: {e}")]) from e
    us = str(doc.get("userset_type", USERSET_TYPE))
    attrs = _entity_attrs(schema)
    if us not in attrs:
        raise DeclarationError([Finding("REBAC-DECL", "error", "userset_type", f"no entity type {us!r}")])
    findings: list[Finding] = []
    rewrites: dict[tuple[str, str], Rewrite] = {}
    for ns, rels in _o(doc.get("relations")).items():
        if ns not in attrs:
            findings.append(Finding("REBAC-DECL", "error", ns, "not an entity type of the schema"))
            continue
        own = {a for a, t in attrs[ns].items() if t == us}
        for rel, text_ in _o(rels).items():
            where = f"{ns}.{rel}"
            if rel not in own:
                findings.append(Finding("REBAC-DECL", "error", where, f"not a {us}-typed attribute of {ns}"))
                continue
            try:
                terms, ops = _parse_rewrite(str(text_))
            except ValueError as e:
                findings.append(Finding("REBAC-DECL", "error", where, f"bad rewrite: {e}"))
                continue
            if ops:
                findings.append(
                    Finding(
                        "REBAC-REWRITE",
                        "error",
                        where,
                        f"rewrite uses {' and '.join(sorted(ops))}: Cedar's hierarchy is a union, so "
                        "inheritance with intersection or exclusion cannot be encoded as Userset edges. "
                        "Keep the rewrite a union and write the exclusion as a forbid on the object.",
                    )
                )
                continue
            for t in terms:
                target = ns if t.via is None else attrs[ns].get(t.via)
                if target is None:
                    findings.append(
                        Finding("REBAC-DECL", "error", where, f"{t.via!r} is not an entity attribute")
                    )
                elif t.relation not in {a for a, ty in attrs[target].items() if ty == us}:
                    findings.append(
                        Finding("REBAC-DECL", "error", where, f"{target} has no relation {t.relation!r}")
                    )
            rewrites[(ns, rel)] = Rewrite(ns, rel, tuple(terms))
    if findings:
        raise DeclarationError(findings)
    return Declarations(us, rewrites)


# --------------------------------------------------------------------------- snapshot


def _uid(d: object) -> Uid:
    o = _o(d)
    return str(o.get("type")), str(o.get("id"))


def derive_edges(decl: Declarations, entities: list[dict[str, Any]]) -> set[tuple[Uid, Uid]]:
    """Userset edges (member, group) the declared rewrites imply for this snapshot."""
    us = decl.userset_type
    out: set[tuple[Uid, Uid]] = set()
    for e in entities:
        typ, oid = _uid(e["uid"])
        attrs = _o(e.get("attrs"))
        for (ns, rel), rw in decl.rewrites.items():
            if ns != typ:
                continue
            group = (us, f"{ns}:{oid}#{rel}")
            for t in rw.terms:
                if t.via is None:
                    if t.relation != rel:  # computed userset on the same object
                        out.add(((us, f"{ns}:{oid}#{t.relation}"), group))
                    continue
                ref = _o(_o(attrs.get(t.via)).get("__entity"))
                if ref:  # an optional attribute (a root's parent) may be absent
                    out.add(((us, f"{ref['type']}:{ref['id']}#{t.relation}"), group))
    return out


def _userset_edges(decl: Declarations, entities: list[dict[str, Any]]) -> set[tuple[Uid, Uid]]:
    us = decl.userset_type
    return {
        (_uid(e["uid"]), _uid(p))
        for e in entities
        if _uid(e["uid"])[0] == us
        for p in cast("list[object]", e.get("parents", []))
        if _uid(p)[0] == us
    }


def _cycles(edges: set[tuple[Uid, Uid]]) -> list[list[Uid]]:
    g: dict[Uid, list[Uid]] = defaultdict(list)
    for a, b in sorted(edges):
        g[a].append(b)
    state: dict[Uid, int] = {}
    found: list[list[Uid]] = []
    for root in sorted(g):
        if state.get(root):
            continue
        stack: list[tuple[Uid, int]] = [(root, 0)]
        path: list[Uid] = []
        while stack:
            n, i = stack.pop()
            if i == 0:
                if state.get(n) == 1:
                    found.append([*path[path.index(n) :], n])
                    continue
                if state.get(n) == 2:
                    continue
                state[n] = 1
                path.append(n)
            kids = g.get(n, [])
            if i < len(kids):
                stack.append((n, i + 1))
                stack.append((kids[i], 0))
            else:
                state[n] = 2
                path.pop()
    return found


def _text(u: Uid) -> str:
    return f'{u[0]}::"{u[1]}"'


def lint_snapshot(
    decl: Declarations, entities: list[dict[str, Any]], *, materialised: bool = True
) -> list[Finding]:
    """Check a snapshot against the declarations.

    `materialised=True`: the snapshot should already contain every derived
    edge (REBAC-EDGE-MISSING otherwise). Either way, a Userset edge no rule
    derives is REBAC-EDGE-UNDECLARED.
    """
    out: list[Finding] = []
    us = decl.userset_type
    for e in entities:
        typ, oid = _uid(e["uid"])
        attrs = _o(e.get("attrs"))
        for ns, rel in decl.rewrites:
            if ns == typ:
                ref = _o(_o(attrs.get(rel)).get("__entity"))
                if (ref.get("type"), ref.get("id")) != (us, f"{ns}:{oid}#{rel}"):
                    out.append(
                        Finding(
                            "REBAC-USERSET-MISMATCH",
                            "error",
                            _text((typ, oid)),
                            f'{rel} must be {us}::"{ns}:{oid}#{rel}", got {ref or "nothing"}',
                        )
                    )
    derived = derive_edges(decl, entities)
    present = _userset_edges(decl, entities)
    for a, b in sorted(present - derived):
        out.append(
            Finding(
                "REBAC-EDGE-UNDECLARED",
                "error",
                _text(a),
                f"{_text(a)} in {_text(b)} is not derived by any declared rewrite: inheritance must be "
                "declared, not hand-written",
            )
        )
    if materialised:
        for a, b in sorted(derived - present):
            out.append(
                Finding(
                    "REBAC-EDGE-MISSING",
                    "error",
                    _text(a),
                    f"derived edge {_text(a)} in {_text(b)} is missing from the snapshot",
                )
            )
    all_edges = {
        (_uid(e["uid"]), _uid(p)) for e in entities for p in cast("list[object]", e.get("parents", []))
    } | derived
    for cyc in _cycles(all_edges):
        out.append(
            Finding(
                "REBAC-CYCLE",
                "error",
                _text(cyc[0]),
                "cyclic relationship data: " + " in ".join(_text(u) for u in cyc),
            )
        )
    return out


def materialise(decl: Declarations, entities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The snapshot with every derived Userset edge added (other edges kept)."""
    out = copy.deepcopy(entities)
    by_uid: dict[Uid, dict[str, Any]] = {_uid(e["uid"]): e for e in out}
    for a, b in sorted(derive_edges(decl, entities)):
        member: dict[str, Any] | None = by_uid.get(a)
        if member is None:
            fresh: dict[str, Any] = {"uid": {"type": a[0], "id": a[1]}, "attrs": {}, "parents": []}
            out.append(fresh)
            by_uid[a] = member = fresh
        parents = cast("list[dict[str, Any]]", member.setdefault("parents", []))
        ref = {"type": b[0], "id": b[1]}
        if ref not in parents:
            parents.append(ref)
    return out

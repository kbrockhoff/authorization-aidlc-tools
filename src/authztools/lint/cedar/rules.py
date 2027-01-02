"""Lint rules for Cedar source policies over the IR (authztools-b3w).

Ported from the Cedar spike (`spikes/policy-language/cedar/scripts/lint.py`)
and generalised: the rank attributes and the tool action group come from
configuration instead of being hard-coded.

- L0 (error): strict schema validation (`cedar validate --validation-mode
  strict`), or Cedar cannot parse the policies.
- L1 (error): every policy has an `@id` annotation (traceability, G3b).
- L2 (error): a rank literal compared with a rank attribute is inside its
  range.
- L3 (error / warning): open set. A permit that can match actions added
  later: `action` unconstrained, or `action in G` for an action group G.
  Error (hole 8b.2) when it can cover tool actions, warning otherwise.
- L4 (error): entity data. Rank attributes are present and inside their
  range; an untagged resource is a coverage gap (hole 8a.5).
- L6 (error): outside the analyzable fragment: templates, and the empty
  set literal `[]` (SymCC cannot type it; use `.isEmpty()`).
- L7 (warning): a wildcard `like` over a principal attribute where it
  widens access. Claims can over-match (hole 8b.4).
- L8 (error): session-tag provenance (authztools-ngl.3). With users in a
  shared role (Lake Formation `role_type`), a data-plane policy reads a
  principal attribute that is not declared as a session tag with its
  trusted source. Such a tag could come from the user (hole 8a.10).

Duplicate `@id` values need no rule: Cedar rejects them (L0).

Rules here are pure: they take the JSON AST, the JSON schema and the entity
data, and return findings keyed by Cedar's policy id (`policyN`) or the
entity uid. `authztools.lint.cedar` runs the toolchain and adds locations.
"""

from __future__ import annotations

from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, cast

from authztools.ir.policy import Rule, read_policies

CMP = ("==", "!=", "<", "<=", ">", ">=")


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str  # error | warning | note
    subject: str | None  # policy @id, entity uid, or None
    message: str
    file: str = "policies"  # policies | entities | schema
    key: str | None = None  # Cedar policy id (policyN) or entity uid, for locating
    hole_class: str | None = None


@dataclass(frozen=True)
class SessionTags:
    """Users in a shared role: principal attributes that arrive as session tags.
    `sources`: attribute -> its trusted source. `resource_types`: the catalog
    entity types whose access those attributes may drive."""

    principal_type: str
    resource_types: frozenset[str]
    sources: Mapping[str, str]
    # lakehouse targets: the lakehouse.yaml text, and declared tags with no
    # session-tag encoding -> why (L9; filled in by `lint` from the schema)
    lakehouse: str | None = None
    unencodable: Mapping[str, str] = field(default_factory=dict[str, str])
    # lakehouse isolation labels: `tenant` / `zone` -> the resource attribute bound to it (L10)
    isolation: Mapping[str, str] = field(default_factory=dict[str, str])


@dataclass(frozen=True)
class LintConfig:
    """`ranks`: attribute name -> inclusive (low, high). `tool_group`: the
    action group whose members are agent tools (None: no tool plane).
    `session`: session-tag declarations (None: principals are not users in a role)."""

    ranks: Mapping[str, tuple[int, int]] = field(default_factory=dict[str, tuple[int, int]])
    tool_group: str | None = None
    session: SessionTags | None = None


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def _l(v: object) -> list[Any]:
    return cast("list[Any]", v) if isinstance(v, list) else []


def _qualify(ns: str, name: str) -> str:
    return f"{ns}::{name}" if ns and "::" not in name else name


# --------------------------------------------------------------------------- schema view


def _record(
    schema: Mapping[str, Any], ns: str, shape: dict[str, Any], seen: frozenset[str] = frozenset()
) -> dict[str, Any]:
    """An entity shape with common-type references resolved: `{"type": "R"}`,
    `{"type": "EntityOrCommon", "name": "R"}`, or a qualified `NS::R`."""
    t = str(shape.get("type", ""))
    if t == "Record" or "attributes" in shape:
        return shape
    name = str(shape.get("name", "")) if t == "EntityOrCommon" else t
    if not name:
        return shape
    tns, _, local = name.rpartition("::")
    tns = tns if "::" in name else ns
    key = f"{tns}::{local}"
    target = _o(_o(_o(schema.get(tns)).get("commonTypes")).get(local))
    if not target or key in seen:
        return shape
    return _record(schema, tns, target, seen | {key})


@dataclass
class SchemaView:
    """The parts of a Cedar JSON schema the rules need."""

    # (action type, id) -> direct parents
    parents: dict[tuple[str, str], set[tuple[str, str]]] = field(
        default_factory=dict[tuple[str, str], set[tuple[str, str]]]
    )
    applies_to: dict[tuple[str, str], set[str]] = field(default_factory=dict[tuple[str, str], set[str]])
    # entity type -> attribute -> required
    attributes: dict[str, dict[str, bool]] = field(default_factory=dict[str, dict[str, bool]])

    @classmethod
    def from_json(cls, schema: Mapping[str, Any]) -> SchemaView:
        v = cls()
        for ns, raw in schema.items():
            body = _o(raw)
            atype = _qualify(ns, "Action")
            for aid, araw in _o(body.get("actions")).items():
                a = _o(araw)
                key = (atype, str(aid))
                v.parents[key] = {
                    (_qualify(ns, str(_o(m).get("type", "Action"))), str(_o(m)["id"]))
                    for m in _l(a.get("memberOf"))
                }
                v.applies_to[key] = {
                    _qualify(ns, str(t)) for t in _l(_o(a.get("appliesTo")).get("resourceTypes"))
                }
            for tname, traw in _o(body.get("entityTypes")).items():
                attrs = _o(_record(schema, ns, _o(_o(traw).get("shape"))).get("attributes"))
                v.attributes[_qualify(ns, str(tname))] = {
                    str(k): bool(_o(a).get("required", True)) for k, a in attrs.items()
                }
        return v

    def descendants(self, group: tuple[str, str]) -> set[tuple[str, str]]:
        out: set[tuple[str, str]] = set()
        frontier = {group}
        while frontier:
            nxt = {a for a, ps in self.parents.items() if ps & frontier and a not in out}
            out |= nxt
            frontier = nxt
        return out

    def find_action(self, name: str) -> tuple[str, str] | None:
        """`crm`, `Action::"crm"` or `NS::Action::"crm"`."""
        if '::"' in name:
            t, _, rest = name.partition('::"')
            key = (t, rest.rstrip('"'))
            return key if key in self.parents else None
        hits = [k for k in self.parents if k[1] == name]
        return hits[0] if len(hits) == 1 else None


# --------------------------------------------------------------------------- AST helpers


def _walk(node: object) -> Iterator[dict[str, Any]]:
    if isinstance(node, dict):
        d = cast("dict[str, Any]", node)
        yield d
        for x in d.values():
            yield from _walk(x)
    elif isinstance(node, list):
        for x in cast("list[object]", node):
            yield from _walk(x)


def _long(e: dict[str, Any]) -> int | None:
    v: object = e.get("Value")
    if isinstance(v, int) and not isinstance(v, bool):
        return v
    inner = _o(_o(e.get("neg")).get("arg"))
    n = _long(inner) if inner else None
    return None if n is None else -n


def _rank_literals(cond: object, ranks: Mapping[str, tuple[int, int]]) -> Iterator[tuple[str, int]]:
    for d in _walk(cond):
        for op in CMP:
            spec = _o(d.get(op))
            if "left" not in spec:
                continue
            for a, b in ((_o(spec["left"]), _o(spec["right"])), (_o(spec["right"]), _o(spec["left"]))):
                attr = _o(a.get(".")).get("attr")
                if attr in ranks:
                    n = _long(b)
                    if n is not None:
                        yield str(attr), n


def _reads_principal(e: object) -> bool:
    return any(d.get("Var") == "principal" for d in _walk(e))


# --------------------------------------------------------------------------- rules


def lint_policies(est: Mapping[str, Any], schema: SchemaView, cfg: LintConfig) -> list[Finding]:
    out: list[Finding] = []
    for tid in _o(est.get("templates")):
        out.append(
            Finding(
                "L6",
                "error",
                None,
                f"template {tid}: templates are outside the analyzable fragment",
                key=str(tid),
            )
        )
    pids = list(_o(est.get("staticPolicies")))
    rules = read_policies(dict(est))
    tools = _tools(schema, cfg, out)
    tool_resources: set[str] = set()
    for t in tools:
        tool_resources |= schema.applies_to.get(t, set())
    for pid, rule in zip(pids, rules, strict=True):
        raw = _o(_o(est["staticPolicies"])[pid])
        name = rule.annotations.get("id")
        if not name:
            out.append(Finding("L1", "error", pid, "policy has no @id annotation", key=pid))
        subject = name or pid
        for attr, n in _rank_literals(raw.get("conditions"), cfg.ranks):
            lo, hi = cfg.ranks[attr]
            if lo <= n <= hi:
                continue
            out.append(
                Finding("L2", "error", subject, f"rank literal {n} on .{attr} outside {lo}..{hi}", key=pid)
            )
        if any(d.get("Set") == [] for d in _walk(raw.get("conditions"))):
            out.append(
                Finding(
                    "L6",
                    "error",
                    subject,
                    "empty set literal `[]` is outside the analyzable fragment (use `.isEmpty()`)",
                    key=pid,
                )
            )
        if rule.effect == "permit":
            out.extend(_open_set(rule, subject, pid, schema, tools, tool_resources))
        out.extend(_like(rule, subject, pid))
        if cfg.session is not None:
            out.extend(_session_provenance(rule, raw, subject, pid, cfg.session))
    return out


def _principal_attrs(cond: object) -> set[str]:
    """Attributes read directly off `principal` (`principal.a`, `principal has a`)."""
    out: set[str] = set()
    for d in _walk(cond):
        for op in (".", "has"):
            e = _o(d.get(op))
            if _o(e.get("left")).get("Var") == "principal" and "attr" in e:
                out.add(str(e["attr"]))
    return out


def _session_provenance(
    rule: Rule, raw: dict[str, Any], subject: str, pid: str, st: SessionTags
) -> Iterator[Finding]:
    if not (
        _resource_may_be(rule.principal, {st.principal_type})
        and _resource_may_be(rule.resource, set(st.resource_types))
    ):
        return
    read = _principal_attrs(raw.get("conditions"))
    yield from _isolation(raw, subject, pid, st, read)
    for attr in sorted(read & set(st.unencodable)):
        yield Finding(
            "L9",
            "error",
            subject,
            f"reads principal.{attr}, a session tag with no lakehouse encoding: {st.unencodable[attr]}",
            key=pid,
            hole_class="8a.10",
        )
    for attr in sorted(read - set(st.sources)):
        yield Finding(
            "L8",
            "error",
            subject,
            f"reads principal.{attr}, which is not a declared session tag. Users in a shared role "
            "carry no other attributes, and a tag without a trusted source may come from the user: "
            f"declare `{attr}: {{source: <IdP>}}` in session_tags",
            key=pid,
            hole_class="8a.10",
        )


_COMPARE = ("==", "!=", "in", "contains", "containsAll", "containsAny", "<", "<=", ">", ">=", "like")


def _reads(node: object, root: str, attrs: Collection[str] | None = None) -> bool:
    """Whether `node` reads an attribute (one of `attrs`, if given) off a path from `root`."""

    def rooted(n: object) -> bool:
        d = _o(n)
        if d.get("Var") == root:
            return True
        return rooted(_o(d.get(".")).get("left")) if "." in d else False

    for d in _walk(node):
        e = _o(d.get("."))
        if e and rooted(e.get("left")) and (attrs is None or e.get("attr") in attrs):
            return True
    return False


def _isolation(
    raw: dict[str, Any], subject: str, pid: str, st: SessionTags, read: set[str]
) -> Iterator[Finding]:
    """L10: tenant and zone come from the role and namespace, never from a session tag."""
    if not st.isolation:
        return
    names = set(st.isolation.values())
    why = (
        "Tenant and zone come from the role and the catalog namespace, never from a session tag "
        "(lakehouse 004 FR-003, FR-009): grant within the tenant and let the module add the tenant term"
    )
    for attr in sorted(read & (names | set(st.isolation))):
        msg = f"reads principal.{attr}, an isolation label taken from a principal attribute. {why}"
        yield Finding("L10", "error", subject, msg, key=pid, hole_class="8a.10")
    for d in _walk(raw.get("conditions")):
        for op in _COMPARE:
            e = _o(d.get(op))
            sides = [e.get("left"), e.get("right") if "right" in e else e.get("pattern")]
            if not e or not all(sides):
                continue
            for a, b in (sides, sides[::-1]):
                if _reads(a, "principal") and _reads(b, "resource", names):
                    label = next(lb for lb, n in st.isolation.items() if _reads(b, "resource", [n]))
                    msg = f"compares a principal attribute with the resource's {label} (`{op}`). {why}"
                    yield Finding("L10", "error", subject, msg, key=pid, hole_class="8a.10")
                    break


def _tools(schema: SchemaView, cfg: LintConfig, out: list[Finding]) -> set[tuple[str, str]]:
    if cfg.tool_group is None:
        return set()
    g = schema.find_action(cfg.tool_group)
    if g is None:
        out.append(
            Finding(
                "L3",
                "error",
                None,
                f"tool group {cfg.tool_group!r} is not an action in the schema",
                file="schema",
            )
        )
        return set()
    return {g, *schema.descendants(g)}


def _resource_may_be(scope: dict[str, Any], types: set[str]) -> bool:
    op = scope.get("op")
    if op == "is":
        return str(scope.get("entity_type")) in types
    if op == "==":
        return str(_o(scope.get("entity")).get("type")) in types
    return True  # All, or `in E` (descendants of any type)


def _open_set(
    rule: Rule,
    subject: str,
    pid: str,
    schema: SchemaView,
    tools: set[tuple[str, str]],
    tool_resources: set[str],
) -> Iterator[Finding]:
    act = rule.action
    if act.get("op") == "All":
        if tools and _resource_may_be(rule.resource, tool_resources):
            yield Finding(
                "L3",
                "error",
                subject,
                "permit with unconstrained action can match tools added later; name the tools literally",
                key=pid,
                hole_class="8b.2",
            )
        else:
            yield Finding(
                "L3",
                "warning",
                subject,
                "permit with unconstrained action covers every action added later",
                key=pid,
            )
        return
    if act.get("op") != "in":
        return
    ents = _l(act.get("entities")) or [act.get("entity")]
    for e in ents:
        key = (str(_o(e).get("type")), str(_o(e).get("id")))
        members = schema.descendants(key)
        if key in tools or members & tools:
            yield Finding(
                "L3",
                "error",
                subject,
                f"permit scoped to action group {key[1]} (covers tools added later); name tools literally",
                key=pid,
                hole_class="8b.2",
            )
        elif members:
            yield Finding(
                "L3",
                "warning",
                subject,
                f"permit scoped to action group {key[1]} covers actions added to the group later",
                key=pid,
            )


def _like(rule: Rule, subject: str, pid: str) -> Iterator[Finding]:
    for use in rule.leaf_uses():
        if not use.permissive:
            continue
        for d in _walk(use.leaf.ast):
            spec = _o(d.get("like"))
            if spec and "Wildcard" in _l(spec.get("pattern")) and _reads_principal(spec.get("left")):
                yield Finding(
                    "L7",
                    "warning",
                    subject,
                    f"wildcard `like` over a principal attribute can over-match: {use.leaf.text}",
                    key=pid,
                    hole_class="8b.4",
                )


def lint_entities(
    entities: Sequence[Mapping[str, Any]], schema: SchemaView, cfg: LintConfig
) -> list[Finding]:
    out: list[Finding] = []
    for e in entities:
        uid = _o(e.get("uid"))
        etype, eid = str(uid.get("type")), str(uid.get("id"))
        declared = schema.attributes.get(etype, {})
        attrs = _o(e.get("attrs"))
        where = f'{etype}::"{eid}"'
        for attr, (lo, hi) in cfg.ranks.items():
            if attr not in declared:
                continue
            if attr not in attrs:
                if declared[attr]:
                    out.append(
                        Finding(
                            "L4",
                            "error",
                            where,
                            f"no {attr} (untagged resource / coverage gap)",
                            file="entities",
                            key=eid,
                            hole_class="8a.5",
                        )
                    )
                continue
            v: object = attrs[attr]
            if not (isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi):
                out.append(
                    Finding(
                        "L4", "error", where, f"{attr} {v!r} outside {lo}..{hi}", file="entities", key=eid
                    )
                )
    return out

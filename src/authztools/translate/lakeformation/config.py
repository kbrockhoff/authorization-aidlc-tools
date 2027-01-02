"""Lake Formation translation inputs (`lakeformation.yaml`) checked
against the source schema.

LF sees an IAM role, an LF permission and the LF-Tags of a catalog
resource. Every resource attribute that a source decision can read must
therefore be an LF-Tag (a finite lattice), a catalog link
(`Table.database`, `Column.table`, `Row.table`), or the row-filter
attribute. Anything else is refused here, before translation, because
LF could not express a decision that depends on it.

Principals are either one IAM role per source principal (`role_arn`
with `{id}` = the principal id), or, with `role_type`, users who assume
a shared IAM role (authztools-ngl.2): `User in Role::"<id>"`, with
`{id}` = the role id. In that mode the user's attributes are session
tags, each declared in `session_tags` with the trusted source that
asserts it (authztools-ngl.3), and the proof holds for every value.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, cast

import yaml

LEVELS = ("database", "table", "column")
KINDS = ("enum", "rank", "bool", "has")


class LakeFormationError(ValueError):
    """The configuration or source cannot be translated; nothing is emitted."""


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def _strs(v: object) -> list[str]:
    return [str(x) for x in cast("list[object]", v)] if isinstance(v, list) else []


@dataclass(frozen=True)
class Tag:
    """One LF-Tag key. `values` are LF tag values; `cedar` maps each to the
    Cedar literal of the source attribute (`has`: presence of the attribute)."""

    key: str
    level: str  # database | table | column
    attribute: str
    kind: str  # enum | rank | bool | has
    values: tuple[str, ...]
    cedar: Mapping[str, str]
    json: Mapping[str, object]  # tag value -> attribute value in Cedar entity JSON
    default: str | None = None  # inherited by resources above `level`

    def value_of(self, attrs: Mapping[str, Any]) -> str | None:
        """The tag value carried by an entity's attributes (None: no valid value)."""
        if self.kind == "has":
            return "true" if self.attribute in attrs else "false"
        v: object = attrs.get(self.attribute)
        for tv, jv in self.json.items():
            if v == jv and type(v) is type(jv):
                return tv
        return None


@dataclass(frozen=True)
class Config:
    catalog_id: str
    principal_type: str
    role_arn: str  # template: {id} is the source principal id
    types: Mapping[str, str]  # database | table | column | row -> entity type
    links: Mapping[str, str]  # table | column | row -> attribute naming its parent
    permissions: Mapping[str, tuple[str, ...]]  # source action -> LF permissions
    tags: tuple[Tag, ...]
    row_attribute: str | None  # Row attribute the data cells filter restricts
    row_values: tuple[str, ...]  # its finite values (enum ids)
    row_value_type: str | None
    row_column: str | None  # Table attribute naming the filtered column
    admins: tuple[str, ...]
    role_type: str | None = None  # user-in-role: grant subjects are ids of this type (ngl.2)
    # principal attribute -> the trusted source that asserts it as a session tag (ngl.3)
    session_tags: Mapping[str, str] = field(default_factory=dict[str, str])

    def arn(self, principal: str) -> str:
        return self.role_arn.replace("{id}", principal)

    @property
    def subject_type(self) -> str:
        """Entity type of grant subjects: the role type, or the principal type."""
        return self.role_type or self.principal_type

    def scope(self, subject: str) -> str:
        """Cedar principal scope matching every request of a grant subject."""
        if self.role_type is not None:
            return f"principal in {self.role_type}::{json.dumps(subject)}"
        return f"principal == {self.principal_type}::{json.dumps(subject)}"

    def level_of(self, etype: str) -> str | None:
        return next((lv for lv, t in self.types.items() if t == etype), None)

    def tags_at(self, level: str) -> list[Tag]:
        return [t for t in self.tags if t.level == level]


# --------------------------------------------------------------------------- schema access


def _body(schema: Mapping[str, Any]) -> dict[str, Any]:
    if set(schema) != {""}:
        raise LakeFormationError(
            "the Lake Formation translator supports a schema in the empty namespace only"
        )
    return _o(schema[""])


def _attrs(body: dict[str, Any], etype: str) -> dict[str, dict[str, Any]]:
    et = _o(_o(body.get("entityTypes")).get(etype))
    return {str(k): _o(v) for k, v in _o(_o(et.get("shape")).get("attributes")).items()}


def _type_name(a: dict[str, Any]) -> str:
    return str(a.get("name", a.get("type")))


def _enum(body: dict[str, Any], etype: str) -> list[str] | None:
    et = _o(_o(body.get("entityTypes")).get(etype))
    return _strs(et["enum"]) if "enum" in et else None


# --------------------------------------------------------------------------- loading


def _tag(key: str, spec: dict[str, Any], body: dict[str, Any], types: dict[str, str]) -> Tag:
    level = str(spec.get("level"))
    if level not in LEVELS:
        raise LakeFormationError(f"tag {key}: level must be one of {LEVELS}")
    etype = types[level]
    attrs = _attrs(body, etype)
    if "has" in spec:
        attr = str(spec["has"])
        if attr not in attrs or attrs[attr].get("required", True):
            raise LakeFormationError(f"tag {key}: `has` needs an optional attribute of {etype}, got {attr!r}")
        cedar = {"true": "true", "false": "false"}
        return Tag(key, level, attr, "has", ("true", "false"), cedar, {"true": True, "false": False}, "false")
    attr = str(spec.get("attribute"))
    if attr not in attrs:
        raise LakeFormationError(f"tag {key}: {etype} has no attribute {attr!r}")
    a = attrs[attr]
    if not a.get("required", True):
        raise LakeFormationError(
            f"tag {key}: {etype}.{attr} is optional; tag a required attribute or use `has`"
        )
    tname = _type_name(a)
    default = None if spec.get("default") is None else str(spec["default"]).lower()
    if tname == "Bool":
        return Tag(
            key,
            level,
            attr,
            "bool",
            ("true", "false"),
            {"true": "true", "false": "false"},
            {"true": True, "false": False},
            default or "false",
        )
    if tname == "Long":
        ranks = _o(spec.get("values"))
        if not ranks or not all(isinstance(v, int) and not isinstance(v, bool) for v in ranks.values()):
            raise LakeFormationError(f"tag {key}: a Long attribute needs `values: {{name: int, ...}}`")
        names = tuple(str(k) for k in ranks)
        return Tag(
            key,
            level,
            attr,
            "rank",
            names,
            {str(k): str(v) for k, v in ranks.items()},
            {str(k): v for k, v in ranks.items()},
            default,
        )
    ids = _enum(body, tname)
    if ids is not None:
        cedar = {i: f'{tname}::"{i}"' for i in ids}
        js: dict[str, object] = {i: {"__entity": {"type": tname, "id": i}} for i in ids}
        return Tag(key, level, attr, "enum", tuple(ids), cedar, js, default)
    raise LakeFormationError(
        f"tag {key}: {etype}.{attr} has type {tname}; use Bool, a ranked Long or an enum"
    )


def _role_arn(d: dict[str, Any]) -> str:
    arn = str(d.get("role_arn", "role/{id}"))
    if "{id}" not in arn:  # a constant would give every grant subject the same IAM role
        raise LakeFormationError(
            "role_arn must contain {id}: each source principal (or, with role_type, each role) "
            "needs its own IAM role"
        )
    return arn


def _member_of(body: dict[str, Any], etype: str) -> set[str]:
    return set(_strs(_o(_o(body.get("entityTypes")).get(etype)).get("memberOfTypes")))


def _session(
    d: dict[str, Any], body: dict[str, Any], principal_type: str
) -> tuple[str | None, dict[str, str]]:
    """`role_type` and `session_tags` (user-in-role principals, ngl.2/ngl.3)."""
    raw_tags = cast("object", d.get("session_tags"))
    if d.get("role_type") is None:
        if raw_tags is not None:
            raise LakeFormationError("session_tags needs role_type: only users in a shared role carry them")
        return None, {}
    role = str(d["role_type"])
    known = set(_o(body.get("entityTypes")))
    if role not in known or principal_type not in known:
        raise LakeFormationError(
            f"role_type {role} and principal_type {principal_type} must be in the schema"
        )
    if _member_of(body, role):  # role nesting would make `principal in Role` reach other roles' grants
        raise LakeFormationError(f"role_type {role} must not be a member of other entity types")
    if _member_of(body, principal_type) != {role}:  # an IAM session is exactly one role
        raise LakeFormationError(
            f"with role_type, {principal_type} must be a member of {role} only "
            f"(`entity {principal_type} in [{role}]`)"
        )
    if raw_tags is not None and not isinstance(raw_tags, dict):
        raise LakeFormationError("session_tags must map principal attributes to {source: ...}")
    attrs = _attrs(body, principal_type)
    tags: dict[str, str] = {}
    for k, v in _o(cast("object", raw_tags)).items():
        if str(k) not in attrs:
            raise LakeFormationError(f"session_tags.{k}: {principal_type} has no attribute {k!r}")
        src: object = _o(v).get("source")
        if not isinstance(src, str) or not src.strip():
            raise LakeFormationError(
                f"session_tags.{k}: `source` is required: the trusted issuer (the IdP) that asserts "
                "the tag. A tag the user can set themself lets them choose their own access"
            )
        tags[str(k)] = src.strip()
    return role, tags


def session_declaration(text: str) -> tuple[str, frozenset[str], dict[str, str]] | None:
    """For lint L8, without the schema: (principal type, catalog entity types,
    attribute -> trusted source) when principals are users in a role. An entry
    without a source is left out, so reading it is an undeclared tag."""
    d = _o(yaml.safe_load(text))
    if d.get("role_type") is None:
        return None
    types = {"database": "Database", "table": "Table", "column": "Column", "row": "Row"}
    types |= {str(k): str(v) for k, v in _o(d.get("entity_types")).items()}
    sources = {str(k): str(_o(v).get("source") or "").strip() for k, v in _o(d.get("session_tags")).items()}
    return (
        str(d.get("principal_type", "User")),
        frozenset(types.values()),
        {k: v for k, v in sources.items() if v},
    )


def load_config(text: str, schema: Mapping[str, Any]) -> Config:
    d = _o(yaml.safe_load(text))
    body = _body(schema)
    types = {"database": "Database", "table": "Table", "column": "Column", "row": "Row"}
    types |= {str(k): str(v) for k, v in _o(d.get("entity_types")).items()}
    links = {"table": "database", "column": "table", "row": "table"} | {
        str(k): str(v) for k, v in _o(d.get("links")).items()
    }
    known = set(_o(body.get("entityTypes")))
    for lv in ("database", "table", "column"):
        if types[lv] not in known:
            raise LakeFormationError(f"entity type {types[lv]} ({lv}) is not in the schema")
    parent = {"table": "database", "column": "table", "row": "table"}
    for child, attr in links.items():
        if child == "row" and types["row"] not in known:
            continue
        a = _attrs(body, types[child]).get(attr)
        if a is None or _type_name(a) != types[parent[child]]:
            raise LakeFormationError(
                f"{types[child]}.{attr} must be a {types[parent[child]]} (the catalog link)"
            )
    actions = _o(body.get("actions"))
    permissions = {str(k): tuple(_strs(v)) for k, v in _o(d.get("permissions")).items()}
    if not permissions:
        raise LakeFormationError("`permissions` (source action -> LF permissions) is required")
    for a in permissions:
        rt = _strs(_o(_o(actions.get(a)).get("appliesTo")).get("resourceTypes"))
        if types["table"] not in rt:
            raise LakeFormationError(f"action {a} must apply to {types['table']} to become an LF table grant")
    owner: dict[str, str] = {}
    for a, perms in permissions.items():
        for perm in perms:
            if perm in owner:  # one LF grant would then stand for both source actions
                raise LakeFormationError(
                    f"actions {owner[perm]} and {a} both map to LF permission {perm}: "
                    "a grant for one would also grant the other"
                )
            owner[perm] = a
    tags = tuple(_tag(str(k), _o(v), body, types) for k, v in _o(d.get("tags")).items())
    for t in tags:
        if t.default is not None and t.default not in t.values:
            raise LakeFormationError(f"tag {t.key}: default {t.default!r} is not one of {list(t.values)}")
        if t.level == "column" and t.default is None:
            raise LakeFormationError(
                f"tag {t.key}: a column-level tag needs `default`; databases carry it so that "
                "tables match TABLE tag-expression grants that name the key"
            )
    if len({t.key for t in tags}) != len(tags) or len({(t.level, t.attribute) for t in tags}) != len(tags):
        raise LakeFormationError("tag keys and tagged attributes must be unique")
    rf = _o(d.get("row_filter"))
    row_attr = str(rf["attribute"]) if rf else None
    row_column = str(rf["column"]) if rf else None
    row_values: tuple[str, ...] = ()
    row_type: str | None = None
    if rf:
        ra = _attrs(body, types["row"]).get(str(row_attr))
        row_type = _type_name(ra) if ra else None
        ids = _enum(body, row_type) if row_type else None
        if not ids:
            raise LakeFormationError(f"row_filter.attribute must be an enum attribute of {types['row']}")
        row_values = tuple(ids)
        ca = _attrs(body, types["table"]).get(str(row_column))
        if ca is None or _type_name(ca) != "String" or ca.get("required", True):
            raise LakeFormationError(
                f"row_filter.column must be an optional String attribute of {types['table']}"
            )
    role_type, session_tags = _session(d, body, str(d.get("principal_type", "User")))
    cfg = Config(
        catalog_id=str(d.get("catalog_id", "")),
        principal_type=str(d.get("principal_type", "User")),
        role_arn=_role_arn(d),
        types=types,
        links=links,
        permissions=permissions,
        tags=tags,
        row_attribute=row_attr,
        row_values=row_values,
        row_value_type=row_type,
        row_column=row_column,
        admins=tuple(_strs(d.get("admins"))),
        role_type=role_type,
        session_tags=session_tags,
    )
    _check_coverage(cfg, body)
    return cfg


def _check_coverage(cfg: Config, body: dict[str, Any]) -> None:
    """Every resource attribute must be a tag, a link, or the row-filter attribute;
    otherwise the synthetic lattice could not stand for every real resource."""
    for lv in ("database", "table", "column", "row"):
        etype = cfg.types[lv]
        if lv == "row" and cfg.row_attribute is None:
            continue
        covered = {t.attribute for t in cfg.tags_at(lv)}
        covered |= {cfg.links[lv]} if lv in cfg.links else set()
        covered |= {cfg.row_attribute} if lv == "row" else set()
        covered |= {cfg.row_column} if lv == "table" and cfg.row_column else set()
        for attr in _attrs(body, etype):
            if attr not in covered:
                raise LakeFormationError(
                    f"{etype}.{attr} is neither an LF-Tag nor a catalog link: LF cannot express "
                    "a decision that reads it"
                )

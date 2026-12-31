"""`lakehouse.yaml`: how a Cedar policy maps onto a terraform-aws-lakehouse
tenant's `attribute_mappings` (authztools-ngl.4, ADR-0004).

The lakehouse module owns the Lake Formation vocabulary: platform labels
`domain`, `sensitivity` and one yes/no label per regulation. `labels`
binds each to a Cedar resource attribute, with the same rules as the
`tags` of a `lakeformation` target. `session_tags` binds each session tag
to a principal attribute: its tag key, its trusted source, the label it
drives, and how IdP tag values encode Cedar values (authztools-ngl.6):

- enum entity: `values` maps tag values to enum ids (default: identity);
- `String`: `values` maps tag values to strings;
- `Long` rank: `values` maps tag values to integers, or to names of the
  `sensitivity` label's values (default, when the tag drives sensitivity:
  the sensitivity names themselves). The rank's downward closure follows
  from the policy (`classification <= clearance`);
- `Set` of enum entities or strings: a closed set of tag values, each
  mapped to a whole set (`SalesMarketing: [sales, marketing]`).

A tag without `drives` is condition-only (authztools-ngl.15): it never
drives a label, and appears only in a mapping's `require_session_tags`,
for rules that combine it with a driving tag (`employment` in "contractors
never read confidential data").

`labels` may also bind `tenant` and `zone` (authztools-ngl.7): enum
resource attributes holding the lakehouse tenant and data zone. They are
never driven by a session tag; the translator maps only the tenant's own
points (and the configured zones) and proves the "never cross-tenant"
invariant on its output.

One tag key per set member is not offered: those keys would all drive one
label, which the lakehouse module refuses as an ambiguous derivation
(004 FR-004).

The configuration is checked by building the equivalent `lakeformation`
configuration (users in a shared role) and loading it against the schema,
so both targets refuse the same things.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, cast

import yaml

from authztools.translate.lakeformation.config import Config, LakeFormationError, Tag
from authztools.translate.lakeformation.config import load_config as load_lf_config

METHODS = ("native_grant", "attribute_role")
DRIVABLE = ("domain", "sensitivity")  # regulation-driven mappings: not yet (only static regulations)
ISOLATION = ("tenant", "zone")  # bound to resource attributes, never driven by a session tag


class LakehouseError(LakeFormationError):
    """The configuration or source cannot be translated; nothing is emitted."""


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def _strs(v: object) -> list[str]:
    return [str(x) for x in cast("list[object]", v)] if isinstance(v, list) else []


@dataclass(frozen=True)
class SessionTag:
    """One session tag: `attribute` (Cedar) is asserted as tag `key` by `source`."""

    attribute: str
    key: str
    source: str
    drives: str | None  # domain | sensitivity; None: condition only (in require_session_tags)
    values: Mapping[str, object]  # IdP tag value -> Cedar JSON value
    optional: bool  # the Cedar attribute is optional

    def literal(self, tag_value: str) -> str:
        """The Cedar literal for an IdP tag value."""
        return cedar_literal(self.values[tag_value])


def cedar_literal(v: object) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, list):
        return "[" + ", ".join(cedar_literal(x) for x in cast("list[object]", v)) + "]"
    e = _o(_o(v).get("__entity"))
    return f"{e['type']}::{json.dumps(e['id'])}" if e else json.dumps(v)


@dataclass(frozen=True)
class LakehouseConfig:
    tenant: str
    method: str
    zones: tuple[str, ...] | None  # None: the tenant's zones
    actions: tuple[str, ...]  # source actions the module's read-only grant stands for
    describe_action: str | None  # the one DESCRIBE stands for (metadata personas); None: every action
    variable: str  # tfvars variable the generated file sets
    labels: Mapping[str, str]  # lakehouse label (domain, sensitivity, regulation:<r>) -> LF tag key
    session: Mapping[str, SessionTag]  # principal attribute -> its session tag
    lf: Config  # the equivalent lakeformation configuration

    def tag(self, label: str) -> Tag:
        key = self.labels[label]
        return next(t for t in self.lf.tags if t.key == key)

    @property
    def isolation(self) -> dict[str, str]:
        """`tenant` / `zone` -> LF tag key, for the ones bound in `labels`."""
        return {lb: k for lb, k in self.labels.items() if lb in ISOLATION}

    def label_of(self, key: str) -> str:
        return next(lb for lb, k in self.labels.items() if k == key)

    @property
    def regulations(self) -> dict[str, str]:
        """Regulation name -> LF tag key."""
        return {lb.split(":", 1)[1]: k for lb, k in self.labels.items() if lb.startswith("regulation:")}


def _label_key(label: str) -> str:
    return label.replace(":", "_")


def lakeformation_text(d: dict[str, Any]) -> str:
    """The equivalent `lakeformation.yaml` (users in a shared role, no row filter)."""
    actions = _strs(d.get("actions")) or ["read", "describe"]
    lf: dict[str, Any] = {
        "catalog_id": "",
        "principal_type": str(d.get("principal_type", "User")),
        "role_type": d.get("role_type"),
        "role_arn": str(d.get("role_arn", "role/{id}")),
        "permissions": {a: [f"LAKEHOUSE_READ_{a}"] for a in actions},
        "tags": {_label_key(str(k)): v for k, v in _o(d.get("labels")).items()},
        "session_tags": {
            str(k): {"source": _o(v).get("source")} for k, v in _o(d.get("session_tags")).items()
        },
    }
    for k in ("entity_types", "links"):
        if k in d:
            lf[k] = d[k]
    return yaml.safe_dump(lf, sort_keys=False)


def _encode(
    attr: str, spec: dict[str, Any], d: dict[str, Any], schema: Mapping[str, Any], principal_type: str
) -> tuple[dict[str, object], bool]:
    """IdP tag value -> Cedar JSON value, and whether the attribute is optional."""
    ets = _o(_o(schema[""]).get("entityTypes"))
    shape = _o(_o(_o(ets.get(principal_type)).get("shape")).get("attributes"))
    if attr not in shape:
        raise LakehouseError(f"session_tags.{attr}: {principal_type} has no attribute {attr}")
    a = _o(shape[attr])
    tname = str(a.get("name", a.get("type")))
    where = f"session_tags.{attr}"
    if "encoding" in spec:
        raise LakehouseError(
            f"{where}: `encoding` {spec['encoding']!r} is not offered. One tag key per set member would "
            "make several keys drive one label, which the lakehouse module refuses (004 FR-004); map "
            "closed tag values to whole sets in `values` instead"
        )
    raw = _o(spec.get("values"))
    if spec.get("values") is not None and not isinstance(spec.get("values"), dict):
        raise LakehouseError(f"{where}: `values` must map tag values to Cedar values")

    values: dict[str, object]
    if tname == "Set":
        el = _o(a.get("element"))
        values = _set_values(where, f"{principal_type}.{attr}", str(el.get("name", el.get("type"))), raw, ets)
    elif _strs(_o(ets.get(tname)).get("enum")):
        ids = _strs(_o(ets.get(tname)).get("enum"))
        values = {}
        for tv, cv in (raw or {i: i for i in ids}).items():
            if str(cv) not in ids:
                raise LakehouseError(f"{where}.values.{tv}: {cv!r} is not one of {tname} {ids}")
            values[str(tv)] = {"__entity": {"type": tname, "id": str(cv)}}
    elif tname == "String":
        if not raw:
            raise LakehouseError(f"{where}: a String attribute needs `values` (tag -> string)")
        values = {str(tv): str(cv) for tv, cv in raw.items()}
    elif tname == "Long":
        values = _rank_values(where, spec, raw, d)
    else:
        raise LakehouseError(
            f"{where}: {principal_type}.{attr} has type {tname}; a session tag encodes an enum, a String, "
            "a Long rank, or a Set of enums or strings"
        )
    if not values or any(not tv for tv in values):
        raise LakehouseError(f"{where}: tag values must not be empty")
    return values, not a.get("required", True)


def _set_values(
    where: str, what: str, et: str, raw: dict[str, Any], ets: dict[str, Any]
) -> dict[str, object]:
    ids = _strs(_o(ets.get(et)).get("enum"))
    if not ids and et != "String":
        raise LakehouseError(
            f"{where}: {what} is a Set of {et}; a session tag encodes a set of enums or strings"
        )
    if not raw:
        raise LakehouseError(f"{where}: a Set attribute needs `values` (tag value -> list of members)")
    values: dict[str, object] = {}
    for tv, members in raw.items():
        if not isinstance(members, list) or not members:
            raise LakehouseError(f"{where}.values.{tv}: expected a non-empty list of members")
        out: list[object] = []
        for m in sorted({str(x) for x in cast("list[object]", members)}):
            if ids and m not in ids:
                raise LakehouseError(f"{where}.values.{tv}: {m!r} is not one of {et} {ids}")
            out.append({"__entity": {"type": et, "id": m}} if ids else m)
        values[str(tv)] = out
    return values


def _rank_values(
    where: str, spec: dict[str, Any], raw: dict[str, Any], d: dict[str, Any]
) -> dict[str, object]:
    """Long rank: tag value -> integer, directly or by sensitivity name."""
    sens = _o(_o(d.get("labels")).get("sensitivity"))
    names = {str(k): v for k, v in _o(sens.get("values")).items()}
    if not raw and not (spec.get("drives") == "sensitivity" and names):
        raise LakehouseError(
            f"{where}: a Long attribute needs `values` (tag value -> rank, or a sensitivity name)"
        )
    values: dict[str, object] = {}
    for tv, cv in (raw or {n: n for n in names}).items():
        if isinstance(cv, int) and not isinstance(cv, bool):
            values[str(tv)] = cv
        elif str(cv) in names and isinstance(names[str(cv)], int):
            values[str(tv)] = int(names[str(cv)])
        else:
            raise LakehouseError(
                f"{where}.values.{tv}: {cv!r} is neither an integer rank nor a sensitivity name "
                f"{sorted(names)}"
            )
    return values


def encoding_problems(text: str, schema: Mapping[str, Any]) -> dict[str, str]:
    """For lint L9: declared session tags with no valid encoding -> why."""
    d = _o(yaml.safe_load(text))
    pt = str(d.get("principal_type", "User"))
    out: dict[str, str] = {}
    for attr, spec in _o(d.get("session_tags")).items():
        try:
            _encode(str(attr), _o(spec), d, schema, pt)
        except LakehouseError as e:
            out[str(attr)] = str(e)
    return out


def _session_tag(
    attr: str, spec: dict[str, Any], d: dict[str, Any], schema: Mapping[str, Any], cfg: Config
) -> SessionTag:
    key = str(spec.get("key") or "")
    if not key or key.lower().startswith(("aws:", "lakehouse:")):
        raise LakehouseError(f"session_tags.{attr}: `key` (the session tag key) is required and not reserved")
    drives = None if spec.get("drives") is None else str(spec["drives"])
    if drives is not None and drives not in DRIVABLE:
        raise LakehouseError(
            f"session_tags.{attr}: `drives` must be one of {DRIVABLE}, or omitted for a condition-only tag"
        )
    values, optional = _encode(attr, spec, d, schema, cfg.principal_type)
    return SessionTag(attr, key, cfg.session_tags[attr], drives, values, optional)


def load_config(text: str, schema: Mapping[str, Any]) -> LakehouseConfig:
    d = _o(yaml.safe_load(text))
    tenant = str(d.get("tenant") or "")
    if not tenant:
        raise LakehouseError("`tenant` (the lakehouse tenant these mappings belong to) is required")
    if d.get("role_type") is None:
        raise LakehouseError("role_type is required: lakehouse mappings apply to users in a shared role")
    labels_raw = _o(d.get("labels"))
    for lb in labels_raw:
        if lb not in ("domain", "sensitivity", *ISOLATION) and not str(lb).startswith("regulation:"):
            raise LakehouseError(
                f"label {lb!r}: lakehouse labels are domain, sensitivity, regulation:<name>, and the "
                "isolation labels tenant and zone"
            )
    if "sensitivity" not in labels_raw:
        raise LakehouseError("the `sensitivity` label is required: every lakehouse mapping limits it")
    lf = load_config_lf(lakeformation_text(d), schema)
    labels = {str(lb): _label_key(str(lb)) for lb in labels_raw}
    kinds = {"domain": ("enum",), "sensitivity": ("enum", "rank"), "tenant": ("enum",), "zone": ("enum",)}
    for lb, key in labels.items():
        t = next(t for t in lf.tags if t.key == key)
        want = kinds.get(lb, ("bool", "has"))  # regulation: a Bool, or presence of an attribute
        if t.kind not in want:
            raise LakehouseError(f"label {lb}: needs a {' or '.join(want)} attribute, got {t.kind}")
    zones = d.get("zones")
    if "tenant" in labels and tenant not in next(t for t in lf.tags if t.key == "tenant").values:
        raise LakehouseError(f"tenant {tenant!r} is not a value of the tenant label's attribute")
    if "zone" in labels and zones is not None:
        known = next(t for t in lf.tags if t.key == "zone").values
        if bad := sorted(set(_strs(zones)) - set(known)):
            raise LakehouseError(f"zones {bad} are not values of the zone label's attribute {known}")
    actions = tuple(lf.permissions)
    session = {a: _session_tag(a, _o(spec), d, schema, lf) for a, spec in _o(d.get("session_tags")).items()}
    iso_attrs = {lb: str(_o(labels_raw[lb]).get("attribute", lb)) for lb in ISOLATION if lb in labels_raw}
    for attr in session:
        if attr in iso_attrs.values() or attr in ISOLATION:
            raise LakehouseError(
                f"session_tags.{attr}: tenant and zone come from the role and the catalog namespace, never "
                "from a session tag (lakehouse 004 FR-003)"
            )
    drivers: dict[str, str] = {}
    for st in session.values():
        if st.drives is None:  # condition only: ANDed into conditioned mappings, never drives a label
            continue
        if st.drives not in labels:
            raise LakehouseError(f"session_tags.{st.attribute}: drives {st.drives}, which is not in `labels`")
        if st.drives in drivers:  # the module refuses this as an ambiguous derivation
            raise LakehouseError(
                f"session_tags {drivers[st.drives]} and {st.attribute} both drive {st.drives}: "
                "the lakehouse module refuses two keys driving one label"
            )
        drivers[st.drives] = st.attribute
    method = str(d.get("method", "native_grant"))
    if method not in METHODS:
        raise LakehouseError(f"method must be one of {METHODS}")
    return LakehouseConfig(
        tenant=tenant,
        method=method,
        zones=None if zones is None else tuple(_strs(zones)),
        actions=actions,
        describe_action=_describe(d, actions),
        variable=str(d.get("variable", "abac_attribute_mappings")),
        labels=labels,
        session=session,
        lf=lf,
    )


def _describe(d: dict[str, Any], actions: tuple[str, ...]) -> str | None:
    v = d.get("describe_action", "describe" if "describe" in actions else None)
    if v is not None and v not in actions:
        raise LakehouseError(f"describe_action {v!r} is not one of actions {list(actions)}")
    return None if v is None else str(v)


def load_config_lf(text: str, schema: Mapping[str, Any]) -> Config:
    """The equivalent lakeformation configuration, loaded against the schema."""
    try:
        return load_lf_config(text, schema)
    except LakeFormationError as e:
        raise LakehouseError(str(e)) from e

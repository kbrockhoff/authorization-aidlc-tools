"""Grants in a lakehouse account that the generated mappings do not make (authztools-ngl.9).

Lake Formation adds every grant together, so I6 must see all of them, not only the
generated attribute mappings (004 integration analysis D9). The account state lists:

- the tenant's static personas, as the module's `tenants` input declares them:
  `readers` (SELECT and DESCRIBE on tables whose labels fall in a box), `stewards`
  and `writers` (SELECT and DESCRIBE on every table of the tenant's zones, besides
  their write permissions), `metadata_readers` and `metadata_writers` (DESCRIBE), and
  `row_filters` (SELECT on a data cells filter of a reader);
- attribute mappings deployed for the tenant that this plan did not generate (the
  module's FR-016 `attribute_mappings` output), and
- principals whose grants are the platform's own (`platform_principals`, e.g. the
  reconciler, data-access and admin roles): known to drift, never data readers.

Every persona and mapping becomes Cedar permits appended to the I6 model, so a grant
that exceeds the source is refuted with a counterexample. The rendering
over-approximates where the module's grant cannot be pinned to the snapshot: a label
the lakehouse config does not bind is unconstrained; a session tag the config does
not declare (or a tag value it does not know) does not condition the grant; a row
filter reads every table in its zone; a metadata writer describes every table in its
zones. A persona whose principal is not one of the source's roles is refuted at once:
the source grants it nothing.

Writes (INSERT, DELETE, ALTER, DROP, CREATE_TABLE) are outside the lakehouse model, as
they are outside the generated mappings: only the reads and describes are proved.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, cast

import yaml

from authztools.translate.lakeformation.translator import Source, permit, tag_cond, tag_of
from authztools.translate.lakehouse.config import ISOLATION, LakehouseConfig, LakehouseError, SessionTag

PERSONAS = ("readers", "stewards", "writers", "metadata_readers", "metadata_writers")
KEYS = (*PERSONAS, "tenant", "row_filters", "attribute_mappings", "platform_principals")
FORMAT = "authztools/lakehouse-account-state/1"


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def _strs(v: object, where: str) -> list[str]:
    if v is None:
        return []
    if not isinstance(v, list) or not all(isinstance(x, str) for x in cast("list[object]", v)):
        raise LakehouseError(f"account state {where}: expected a list of strings")
    return list(cast("list[str]", v))


@dataclass(frozen=True)
class ExternalGrant:
    """One grant outside the plan, in label terms."""

    name: str  # e.g. readers.analyst_all, attribute_mappings.hand_made
    principal_arn: str
    describe_only: bool
    labels: tuple[tuple[str, tuple[str, ...]], ...]  # lakehouse label -> allowed values; absent: any
    # (session tag key, tag values) the grant requires, for mappings; an empty tuple: any session
    session: tuple[tuple[str, tuple[str, ...]], ...] = ()


@dataclass(frozen=True)
class LakehouseAccount:
    tenant: str
    data: Mapping[str, Any]  # the loaded document, normalised (written back as the account-state file)
    principals: Mapping[str, str] = field(default_factory=dict[str, str])  # arn -> persona or mapping kind

    def grants(self, lh: LakehouseConfig, native: Sequence[str] | None = None) -> list[ExternalGrant]:
        """Every persona and external mapping as grants, over-approximated where needed.

        `native`: the tenant's eligible principals under native_grant; a native mapping reaches
        all of them (one eligibility tag per tenant), not only its own.

        An omitted `zones` is every zone of the tenant, not the generated mappings' zones:
        the account state does not say which zones the tenant has, and a wider external
        grant only makes I6 harder to prove (sound)."""
        out: list[ExternalGrant] = []

        def iso(z: object) -> list[tuple[str, tuple[str, ...]]]:
            zz = _strs(z, "zones") if z is not None else None
            res: list[tuple[str, tuple[str, ...]]] = [("tenant", (lh.tenant,))]
            if zz is not None:
                res.append(("zone", tuple(zz)))
            return res

        for name, p in sorted(_o(self.data.get("readers")).items()):
            labels = iso(p.get("zones"))
            labels.append(("sensitivity", tuple(_strs(p.get("sensitivity_values"), f"readers.{name}"))))
            if p.get("domains") is not None:
                labels.append(("domain", tuple(_strs(p["domains"], f"readers.{name}.domains"))))
            labels += _regulations(lh, _strs(p.get("regulations"), f"readers.{name}.regulations"))
            out.append(ExternalGrant(f"readers.{name}", str(p["principal_arn"]), False, tuple(labels)))
        for arn in _strs(self.data.get("stewards"), "stewards"):  # every table of the tenant's zones
            out.append(ExternalGrant(f"stewards.{arn}", arn, False, tuple(iso(None))))
        for kind in ("writers", "metadata_readers", "metadata_writers"):
            for name, p in sorted(_o(self.data.get(kind)).items()):
                desc = kind != "writers"
                out.append(
                    ExternalGrant(f"{kind}.{name}", str(p["principal_arn"]), desc, tuple(iso(p.get("zones"))))
                )
        readers = _o(self.data.get("readers"))
        for name, f in sorted(_o(self.data.get("row_filters")).items()):
            r = _o(readers.get(str(f.get("reader"))))
            if not r:
                raise LakehouseError(
                    f"account state row_filters.{name}: reader {f.get('reader')!r} is not in readers"
                )
            # the table name is not mapped to the snapshot: every table in the filter's zone
            out.append(
                ExternalGrant(f"row_filters.{name}", str(r["principal_arn"]), False, tuple(iso([f["zone"]])))
            )
        for name, m in sorted(_o(self.data.get("attribute_mappings")).items()):
            out += _mapping_grants(lh, name, m, iso(m.get("zones")), native)
        return out


def _regulations(lh: LakehouseConfig, listed: Sequence[str]) -> list[tuple[str, tuple[str, ...]]]:
    """Data labelled yes for a regulation is readable only if the grant lists it."""
    return [
        (f"regulation:{r}", ("true", "false") if r in listed else ("false",)) for r in sorted(lh.regulations)
    ]


def _mapping_grants(
    lh: LakehouseConfig,
    name: str,
    m: Mapping[str, Any],
    iso: list[tuple[str, tuple[str, ...]]],
    native: Sequence[str] | None = None,
) -> list[ExternalGrant]:
    where = f"attribute_mappings.{name}"
    label = str(m.get("label", ""))
    if label not in ("domain", "sensitivity"):
        raise LakehouseError(f"account state {where}: label must be domain or sensitivity, got {label!r}")
    values = _o(m.get("values"))
    statics = list(iso)
    if label != "sensitivity" and m.get("sensitivity_values") is not None:
        statics.append(("sensitivity", tuple(_strs(m["sensitivity_values"], f"{where}.sensitivity_values"))))
    if label != "domain" and m.get("domains") is not None:
        statics.append(("domain", tuple(_strs(m["domains"], f"{where}.domains"))))
    statics += _regulations(lh, _strs(m.get("regulations"), f"{where}.regulations"))
    require = tuple(
        (str(k), tuple(_strs(v, f"{where}.require_session_tags.{k}")))
        for k, v in sorted(_o(m.get("require_session_tags")).items())
    )
    out: list[ExternalGrant] = []
    own = _strs(m.get("eligible_principals"), f"{where}.eligible_principals")
    reach = (
        sorted({*own, *native})
        if native is not None and m.get("method", "native_grant") == "native_grant"
        else own
    )
    for arn in reach:
        for tv, lv in sorted(values.items()):
            labels = (*statics, (label, tuple(_strs(lv, f"{where}.values.{tv}"))))
            session = ((str(m.get("session_tag_key", "")), (str(tv),)), *require)
            out.append(ExternalGrant(f"{where}.{tv}", arn, False, tuple(labels), session))
    return out


def load_account(text: str) -> LakehouseAccount:
    d = _o(yaml.safe_load(text))
    if unknown := sorted(set(d) - set(KEYS) - {"format"}):
        raise LakehouseError(f"unknown account state keys {unknown}")
    tenant = str(d.get("tenant") or "")
    if not tenant:
        raise LakehouseError("account state: `tenant` is required")
    principals: dict[str, str] = {}
    for name, p in _o(d.get("readers")).items():
        if not isinstance(p.get("principal_arn"), str) or p.get("sensitivity_values") is None:
            raise LakehouseError(
                f"account state readers.{name}: principal_arn and sensitivity_values are required"
            )
        principals[p["principal_arn"]] = "reader"
    for kind in ("writers", "metadata_readers", "metadata_writers"):
        for name, p in _o(d.get(kind)).items():
            if not isinstance(p.get("principal_arn"), str):
                raise LakehouseError(f"account state {kind}.{name}: principal_arn is required")
            principals.setdefault(p["principal_arn"], kind.rstrip("s"))
    for arn in _strs(d.get("stewards"), "stewards"):
        principals.setdefault(arn, "steward")
    for name, m in _o(d.get("attribute_mappings")).items():
        for arn in _strs(_o(m).get("eligible_principals"), f"attribute_mappings.{name}.eligible_principals"):
            principals.setdefault(arn, "attribute-mapping")
    for arn in _strs(d.get("platform_principals"), "platform_principals"):
        principals.setdefault(arn, "platform")
    return LakehouseAccount(tenant, d, principals)


def from_module(
    tenant: str,
    tenants: Mapping[str, Any],
    attribute_mappings: Mapping[str, Any] | None = None,
    generated: Mapping[str, Any] | None = None,
    platform_principals: Sequence[str] = (),
) -> dict[str, Any]:
    """The account-state document from the module's inputs and outputs.

    `tenants` is the module's `tenants` variable (or a tfvars file setting it);
    `attribute_mappings` its FR-016 output (or `terraform output -json`); `generated`
    the plan's own mappings, which are left out when deployed unchanged."""
    tv = _unwrap(tenants, "tenants")
    if tenant not in tv:
        raise LakehouseError(f"tenant {tenant!r} is not in the module's tenants ({sorted(tv)})")
    t = _o(tv[tenant])
    out: dict[str, Any] = {"format": FORMAT, "tenant": tenant}
    for k in (*PERSONAS, "row_filters"):
        if t.get(k):
            out[k] = t[k]
    if attribute_mappings is not None:
        am = _o(_unwrap(attribute_mappings, "attribute_mappings").get(tenant))
        own = _o(generated)
        external = {n: m for n, m in am.items() if n not in own or _strip(own[n]) != _strip(_o(m))}
        if external:
            out["attribute_mappings"] = external
    if platform_principals:
        out["platform_principals"] = sorted(platform_principals)
    return out


def _unwrap(d: Mapping[str, Any], name: str) -> dict[str, Any]:
    """`terraform output -json` and tfvars files both nest the value under its name."""
    v = _o(d.get(name, d))
    if name in d and "value" in v:
        return _o(v["value"])
    return v


def _strip(m: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in m.items() if k not in ("name", "source_rules")}


# --------------------------------------------------------------------------- Cedar


def render_external(
    account: LakehouseAccount, lh: LakehouseConfig, src: Source, native: Sequence[str] | None = None
) -> tuple[str, list[str]]:
    """The account's grants as Cedar permits for the I6 model, and the grants refuted
    outright (a principal that is not a source role: the source grants it nothing)."""
    cfg = src.cfg
    roles = {cfg.arn(r): r for r in src.principals}
    describe = [a for a in cfg.permissions if a == lh.describe_action] or list(cfg.permissions)
    out = ["// GENERATED: grants in the account outside the plan (account state, authztools-ngl.9)"]
    refuted: list[str] = []
    for g in account.grants(lh, native):
        role = roles.get(g.principal_arn)
        if role is None:
            refuted.append(
                f"account state {g.name}: {g.principal_arn} is not a {cfg.role_type} of the source "
                "(role_arn), which grants it nothing"
            )
            continue
        conds: list[str] = []
        for key, tvs in g.session:
            st = next((s for s in lh.session.values() if s.key == key), None)
            if st is not None and set(tvs) <= set(st.values):
                conds.append(session_cond(st, tvs))  # else: any session (over-approximation)
        bound = [(lh.labels[lb], vals) for lb, vals in g.labels if lb in lh.labels]
        for lb, vals in bound:
            if bad := sorted(set(vals) - set(tag_of(cfg, lb).values)):
                raise LakehouseError(f"account state {g.name}: {lh.label_of(lb)} values {bad} are not known")
        for a in describe if g.describe_only else cfg.permissions:
            for lv in sorted(src.applies(a)):
                cs = conds + [tag_cond(cfg, tag_of(cfg, k), lv, list(vals)) for k, vals in bound]
                pol = permit(f"account.{g.name}.{role}.{a}.{lv}", cfg.scope(role), a, cfg.types[lv], cs)
                if pol:
                    out.append(f"// {g.name} ({g.principal_arn})\n{pol}")
    return "\n\n".join(out) + "\n", refuted


def session_cond(st: SessionTag, tvs: Sequence[str]) -> str:
    alts = [f"principal.{st.attribute} == {st.literal(tv)}" for tv in tvs]
    cond = alts[0] if len(alts) == 1 else "(" + " || ".join(alts) + ")"
    return f"principal has {st.attribute} && {cond}" if st.optional else cond


def dump(doc: Mapping[str, Any]) -> str:
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


__all__: Sequence[str] = (
    "FORMAT",
    "ISOLATION",
    "ExternalGrant",
    "LakehouseAccount",
    "from_module",
    "load_account",
    "render_external",
    "session_cond",
)

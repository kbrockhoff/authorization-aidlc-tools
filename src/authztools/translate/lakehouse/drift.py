"""Drift in a lakehouse account: live Lake Formation grants against the plan (ngl.9).

Input is what `ListPermissions` returns (`PrincipalResourcePermissions`), listed by the
tenant's resources as the reconciler lists them (004 plan R5). Each grant is one of:

- **owned**: its condition carries the reconciler's ownership marker for this tenant,
  `"lakehouse-abac:<tenant>" == "lakehouse-abac:<tenant>"`, it goes to
  `<account>:IAMPrincipals` (the released reconciler's grantee, terraform-aws-lakehouse
  v0.6.0), its permissions are SELECT or DESCRIBE without grant option, and its
  condition is the reconciler's for one of the tenant's native mappings: the tenant's
  eligibility term, the mapped tag with some of the mapping's values, its
  `require_session_tags`, the marker. Not drift.
- **owned-exceeds** (fails open): marked and to IAMPrincipals, but with other
  permissions, a grant option, or a condition no native mapping produces.
- **owned-unexpected** (fails open): marked for this tenant, but to another principal
  (the reconciler grants only to IAMPrincipals), or with no native mapping at all.
- **other-tenant-marker** (fails open): marked by another tenant's reconciler, on this
  tenant's resources.
- **declared**: unmarked, to a persona or a platform principal the account state
  lists. Not drift: I6 proves the personas. A reader may hold only SELECT and DESCRIBE,
  a metadata reader only DESCRIBE, neither with grant option; more is
  **declared-exceeds** (fails open).
- **undeclared-grant** (fails open): unmarked, to a principal the account state lists
  only as eligible for an attribute mapping. Its grants come from a reconciler and are
  marked; an unmarked one is outside every declaration.
- **iam-allowed-principals** (fails open): the IAM-only default is back (hole 8a.1).
- **foreign-grant** (fails open): anything else. Lake Formation adds it to every other
  grant, and I6 has not seen it. Add it to the account state (and prove it) or revoke it.

A declared persona with no grant at all is reported as **declared-missing** (fails
closed). The reconciler's expected grant set is worked out from live table tags at
run time, so missing reconciler grants are not checked here (that is the reconciler
proof, authztools-ngl.10).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, cast

from authztools.translate.lakehouse.account import LakehouseAccount
from authztools.translate.lakehouse.config import LakehouseError

MARKER = re.compile(r'"lakehouse-abac:([^"\\]*)"\s*==\s*"lakehouse-abac:\1"')
IAM_ALLOWED = "IAM_ALLOWED_PRINCIPALS"


def marker(tenant: str) -> str:
    return f'"lakehouse-abac:{tenant}" == "lakehouse-abac:{tenant}"'


@dataclass(frozen=True)
class DriftItem:
    kind: str
    fails_open: bool
    detail: dict[str, Any]


@dataclass
class DriftResult:
    items: list[DriftItem] = field(default_factory=list[DriftItem])
    owned: int = 0
    declared: int = 0
    not_checked: list[str] = field(default_factory=list[str])

    @property
    def passed(self) -> bool:
        return not any(i.fails_open for i in self.items)

    def to_json(self) -> dict[str, Any]:
        return {
            "owned": self.owned,
            "declared": self.declared,
            "drift": [{"kind": i.kind, "fails_open": i.fails_open, **i.detail} for i in self.items],
            "not_checked": self.not_checked,
        }


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def load_permissions(doc: object) -> list[dict[str, Any]]:
    """`aws lakeformation list-permissions` output, or a list of its entries."""
    raw: object = doc
    if isinstance(doc, dict):
        raw = cast("dict[str, Any]", doc).get("PrincipalResourcePermissions")
    if not isinstance(raw, list):
        raise LakehouseError("permissions: expected ListPermissions output (PrincipalResourcePermissions)")
    return [_o(e) for e in cast("list[object]", raw)]


def iam_principals(plan: Mapping[str, Any], account: LakehouseAccount | None) -> set[str]:
    """`<account>:IAMPrincipals` for the accounts of the native mappings' eligible principals: the
    reconciler's grantee (it grants to IAMPrincipals, gated by the tenant's eligibility tag)."""
    accounts = {
        str(p).split(":")[4]
        for m in _native(plan, account)
        for p in cast("list[object]", m.get("eligible_principals") or [])
        if str(p).startswith("arn:") and len(str(p).split(":")) > 5
    }
    return {f"{a}:IAMPrincipals" for a in accounts}


READ_ONLY = {"reader": {"SELECT", "DESCRIBE"}, "metadata_reader": {"DESCRIBE"}}
OWNED_PERMISSIONS = {"SELECT", "DESCRIBE"}


def _native(plan: Mapping[str, Any], account: LakehouseAccount | None) -> list[dict[str, Any]]:
    maps = [_o(m) for m in cast("list[object]", plan.get("mappings") or [])]
    if account is not None:
        maps += [_o(m) for m in _o(account.data.get("attribute_mappings")).values()]
    return [m for m in maps if m.get("method", plan.get("method")) == "native_grant"]


def _session(expr: str, tenant: str) -> list[tuple[str, tuple[str, ...]]] | None:
    """The mapped and required (tag key, values) terms of a condition of exactly the
    reconciler's form (the eligibility term first, the marker last), or None."""
    from authztools.translate.lakehouse.reconciler import TAGS, condition  # noqa: PLC0415 - import cycle

    q = r'"(?:[^"\\]|\\.)*"'
    part = re.compile(
        re.escape(TAGS)
        + rf"\.hasTag\(({q})\) && (\[(?:{q}(?:, )?)*\])\.contains\("
        + re.escape(TAGS)
        + r"\.getTag\(\1\)\)"
    )
    try:
        session = [
            (str(json.loads(m.group(1))), tuple(str(v) for v in json.loads(m.group(2))))
            for m in part.finditer(expr)
        ]
    except json.JSONDecodeError:
        return None
    session = session[1:]  # the eligibility term; condition() writes it back
    return session if session and condition(tenant, session) == expr else None


def _mapping_condition(session: Sequence[tuple[str, tuple[str, ...]]], m: Mapping[str, Any]) -> bool:
    """Could the reconciler write this session condition for mapping m?"""
    (key, vals), rest = session[0], list(session[1:])
    require = [
        (str(k), tuple(sorted(set(map(str, v)))))
        for k, v in sorted(_o(m.get("require_session_tags")).items())
    ]
    return (
        key == m.get("session_tag_key")
        and bool(vals)
        and set(vals) <= set(_o(m.get("values")))
        and rest == require
    )


def _owned_problems(
    expr: str,
    tenant: str,
    perms: Sequence[str],
    grant_option: bool,
    principal: str,
    native: Sequence[Mapping[str, Any]],
) -> str:
    """Why a marked grant to IAMPrincipals is not one the reconciler writes ("" if it is)."""
    del principal  # every native mapping reaches every eligible principal (one eligibility tag)
    why: list[str] = []
    if not set(perms) <= OWNED_PERMISSIONS or grant_option:
        why.append("the reconciler grants only SELECT and DESCRIBE, without grant option")
    session = _session(expr, tenant)
    if session is None or not any(_mapping_condition(session, m) for m in native):
        why.append("the condition is not the reconciler's for any native mapping")
    return "; ".join(why)


def drift(
    permissions: Sequence[Mapping[str, Any]], plan: Mapping[str, Any], account: LakehouseAccount | None
) -> DriftResult:
    tenant = str(plan.get("tenant") or "")
    if account is not None and account.tenant != tenant:
        raise LakehouseError(f"account state is for tenant {account.tenant!r}, the plan for {tenant!r}")
    ok = iam_principals(plan, account)
    known = dict(account.principals) if account is not None else {}
    out = DriftResult(
        not_checked=[
            "missing reconciler grants (worked out from live table tags at run time; authztools-ngl.10)",
            "write grants of declared personas (writes are outside the lakehouse model)",
            "the tables and columns of owned and declared grants (needs the live table tags)",
        ]
    )
    native = _native(plan, account)
    if account is None:
        out.not_checked.append(
            "personas and external mappings (no account state: every unmarked grant is foreign)"
        )
    seen: set[str] = set()
    for e in permissions:
        principal = str(_o(e.get("Principal")).get("DataLakePrincipalIdentifier", ""))
        expr = str(_o(e.get("Condition")).get("Expression", ""))
        perms = sorted(
            {*map(str, e.get("Permissions") or []), *map(str, e.get("PermissionsWithGrantOption") or [])}
        )
        detail: dict[str, Any] = {"principal": principal, "resource": e.get("Resource"), "permissions": perms}
        if expr:
            detail["condition"] = expr
        tenants = set(MARKER.findall(expr))
        grant_option = bool(e.get("PermissionsWithGrantOption"))
        if tenant in tenants:
            if principal in ok:
                why = _owned_problems(expr, tenant, perms, grant_option, principal, native)
                if why:
                    out.items.append(DriftItem("owned-exceeds", True, detail | {"why": why}))
                else:
                    out.owned += 1
            else:
                out.items.append(
                    DriftItem(
                        "owned-unexpected",
                        True,
                        detail | {"why": "marked for this tenant, but not to the reconciler's IAMPrincipals"},
                    )
                )
        elif tenants:
            out.items.append(
                DriftItem("other-tenant-marker", True, detail | {"marker_tenants": sorted(tenants)})
            )
        elif principal == IAM_ALLOWED:
            out.items.append(DriftItem("iam-allowed-principals", True, detail))
        elif known.get(principal) == "attribute-mapping":
            out.items.append(
                DriftItem(
                    "undeclared-grant",
                    True,
                    detail | {"why": "unmarked, to a principal declared only as eligible for a mapping"},
                )
            )
        elif principal in known:
            bound = READ_ONLY.get(known[principal])
            if bound is not None and (not set(perms) <= bound or grant_option):
                out.items.append(
                    DriftItem(
                        "declared-exceeds",
                        True,
                        detail | {"persona": known[principal], "allowed": sorted(bound)},
                    )
                )
            else:
                out.declared += 1
            seen.add(principal)
        else:
            out.items.append(DriftItem("foreign-grant", True, detail))
    personas = {p: k for p, k in known.items() if k not in ("platform", "attribute-mapping")}
    for p, kind in sorted(personas.items()):
        if p not in seen:
            out.items.append(DriftItem("declared-missing", False, {"principal": p, "persona": kind}))
    return out


__all__: Sequence[str] = ("MARKER", "DriftItem", "DriftResult", "drift", "load_permissions", "marker")

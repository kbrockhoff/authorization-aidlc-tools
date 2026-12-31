"""Drift in a lakehouse account: live Lake Formation grants against the plan (ngl.9).

Input is what `ListPermissions` returns (`PrincipalResourcePermissions`), listed by the
tenant's resources as the reconciler lists them (004 plan R5). Each grant is one of:

- **owned**: its condition carries the reconciler's ownership marker for this tenant,
  `"lakehouse-abac:<tenant>" == "lakehouse-abac:<tenant>"`, and its principal is
  eligible for a `native_grant` mapping (the plan's, or the account state's). Not drift.
- **owned-unexpected** (fails open): marked for this tenant, but no mapping makes its
  principal eligible; the reconciler revokes it on its next run.
- **other-tenant-marker** (fails open): marked by another tenant's reconciler, on this
  tenant's resources.
- **declared**: unmarked, to a principal the account state lists (a persona, an
  external mapping's principal or a platform principal). Not drift: I6 proves the
  personas and mappings.
- **iam-allowed-principals** (fails open): the IAM-only default is back (hole 8a.1).
- **foreign-grant** (fails open): anything else. Lake Formation adds it to every other
  grant, and I6 has not seen it. Add it to the account state (and prove it) or revoke it.

A declared persona with no grant at all is reported as **declared-missing** (fails
closed). The reconciler's expected grant set is worked out from live table tags at
run time, so missing reconciler grants are not checked here (that is the reconciler
proof, authztools-ngl.10).
"""

from __future__ import annotations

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


def eligible(plan: Mapping[str, Any], account: LakehouseAccount | None) -> set[str]:
    """Principals a native_grant mapping (the plan's or the account's) makes eligible."""
    maps = [_o(m) for m in cast("list[object]", plan.get("mappings") or [])]
    if account is not None:
        maps += [_o(m) for m in _o(account.data.get("attribute_mappings")).values()]
    return {
        str(p)
        for m in maps
        if m.get("method", plan.get("method")) == "native_grant"
        for p in cast("list[object]", m.get("eligible_principals") or [])
    }


def drift(
    permissions: Sequence[Mapping[str, Any]], plan: Mapping[str, Any], account: LakehouseAccount | None
) -> DriftResult:
    tenant = str(plan.get("tenant") or "")
    if account is not None and account.tenant != tenant:
        raise LakehouseError(f"account state is for tenant {account.tenant!r}, the plan for {tenant!r}")
    ok = eligible(plan, account)
    known = dict(account.principals) if account is not None else {}
    out = DriftResult(
        not_checked=[
            "missing reconciler grants (worked out from live table tags at run time; authztools-ngl.10)",
            "write grants of declared personas (writes are outside the lakehouse model)",
        ]
    )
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
        if tenant in tenants:
            if principal in ok:
                out.owned += 1
            else:
                out.items.append(
                    DriftItem(
                        "owned-unexpected",
                        True,
                        detail
                        | {"why": "marked for this tenant, but no native_grant mapping makes it eligible"},
                    )
                )
        elif tenants:
            out.items.append(
                DriftItem("other-tenant-marker", True, detail | {"marker_tenants": sorted(tenants)})
            )
        elif principal == IAM_ALLOWED:
            out.items.append(DriftItem("iam-allowed-principals", True, detail))
        elif principal in known:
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

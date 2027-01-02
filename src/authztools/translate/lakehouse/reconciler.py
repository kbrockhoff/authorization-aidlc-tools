"""The lakehouse reconciler's grant algorithm, and its proof (authztools-ngl.10).

Under `native_grant` the module's reconciler Lambda makes the grants at run time, from
`desired.json` and the live table and column LF-tags (004 plan, "ABAC reconciler",
steps 3 and 4). So the attested tfvars file is not the grant set Lake Formation
enforces (integration analysis D10). This module:

1. **Implements the released algorithm** as a reference (`desired_grants`, equal grant for
   grant to terraform-aws-lakehouse v0.6.0 `modules/abac-reconciler/src/reconciler.py`, which
   `tests/test_lakehouse_reconciler.py` runs on every label combination): for each native
   mapping,
   - DESCRIBE on each mapping zone's database, conditioned on every tag value;
   - per table, the columns each tag value selects (effective labels: the table's,
     overridden by the column's own; driven label among the value's translations;
     `sensitivity_values`, required unless sensitivity is driven, and `domains` as static
     dimensions; regulation keys `no` unless the mapping lists the regulation; the tenant
     tag and the mapping zones), and SELECT on `TableWithColumns` for each distinct
     column set, conditioned on the tag values that select it. No DESCRIBE on tables;
   - every grant goes to `<account>:IAMPrincipals`. Its condition is the tenant's
     eligibility term (`lakehouse:abac-eligible:<tenant>` = `true`, a role tag on every
     eligible principal), the mapped tag, each `require_session_tags` entry (values
     sorted and de-duplicated), and the ownership marker. So each native grant reaches
     every eligible principal of every native mapping of the tenant.

2. **Proves it once per plan** (`prove_reconciler`): the algorithm runs on the label
   lattice, one synthetic table per combination of database and table label values with
   one column per combination of column label values, so on every table the reconciler
   could ever see, not only the snapshot's. Its grants, as Cedar named-resource permits
   for every eligible role of the tenant (over-approximated: column SELECT also allows
   every mapped action on the table), must allow nothing the lakehouse model denies for
   every eligible role, every combination of declared session-tag values (and absent
   optional tags), every mapped action, and every synthetic table and column. Then
   reconciler grants => model, and I6 proves model => source, so the reconciler's output
   never allows more than the source. Where the model allows more (a table none of whose
   columns match gets no SELECT), access is lost, not gained: those requests are
   reported. Rows are read through table grants in both, so they are not compared
   separately.

3. **Checks `desired.json`** (`check_desired`): the file the module renders into the
   reconciler package must carry this tenant, its eligibility tag, and exactly the
   proved native mappings (the plan's and the account state's), compared on the fields
   the module renders with its defaults (omitted zones are the tenant's). It is then an
   attested subject.

What stays outside: the reconciler's AWS calls (listing, revoking, granting), its row
filters (RLS policies: they only narrow rows, and authztools emits none), Lake
Formation's evaluation of the condition (sandbox S1), the eligibility tag being on
exactly the eligible principals and never settable by a session, and the live tags
matching the catalog's labels (the data binding I6 already assumes).
"""

from __future__ import annotations

import itertools
import json
import os
import tempfile
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from authztools.toolchain import ProofStatus, Toolchain
from authztools.translate.lakeformation.translator import Source, decide_all, permit, sample_attrs, uid
from authztools.translate.lakehouse.config import LakehouseConfig, LakehouseError
from authztools.translate.lakehouse.drift import marker

RECONCILER_FORMAT = "authztools/lakehouse-reconciler-proof/1"
TAGS = "context.iam.principalTags"
WORKERS = min(8, os.cpu_count() or 1)


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def _strs(v: object) -> list[str]:
    return [str(x) for x in cast("list[object]", v)] if isinstance(v, list) else []


@dataclass(frozen=True)
class Table:
    """A table as the reconciler sees it: effective labels from live LF-tags."""

    name: str
    labels: Mapping[str, str]  # lakehouse label -> value (database labels inherited)
    columns: Mapping[str, Mapping[str, str]]  # column -> its own column-level labels


@dataclass(frozen=True)
class NamedGrant:
    """One grant to `<account>:IAMPrincipals`: SELECT on a table's columns, or DESCRIBE on a
    zone's database (`table` None)."""

    zone: str | None  # the zone of the database; None: the lattice has no zone label
    table: str | None  # None: the database
    columns: tuple[str, ...] | None  # None: the database grant
    permissions: tuple[str, ...]
    mapping: str
    session: tuple[tuple[str, tuple[str, ...]], ...]  # (tag key, values): the mapped tag first
    condition: str


def eligibility_tag(tenant: str) -> str:
    """The tenant's eligibility tag key: a role tag on every eligible principal (FR-007)."""
    return f"lakehouse:abac-eligible:{tenant}"


def _quote(value: str) -> str:
    """The reconciler's string quoting (not JSON: non-ASCII stays as is)."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def tag_term(key: str, values: Sequence[str]) -> str:
    vals = ", ".join(_quote(v) for v in sorted(set(values)))
    return f"{TAGS}.hasTag({_quote(key)}) && [{vals}].contains({TAGS}.getTag({_quote(key)}))"


def condition(tenant: str, session: Sequence[tuple[str, Sequence[str]]]) -> str:
    """The grant condition: the eligibility term, the mapped tag, each required tag (sorted by
    key, as the reconciler writes them), then the ownership marker."""
    terms = [tag_term(eligibility_tag(tenant), ["true"]), *(tag_term(k, vs) for k, vs in session)]
    return " && ".join([*terms, marker(tenant)])


def native_eligible(desired: Mapping[str, Any]) -> list[str]:
    """Every eligible principal of the tenant's native mappings: each native grant reaches all of
    them, since they share the tenant's eligibility tag."""
    return sorted(
        {
            str(p)
            for m in _o(desired.get("mappings")).values()
            if _o(m).get("method", "native_grant") == "native_grant"
            for p in _strs(_o(m).get("eligible_principals"))
        }
    )


def _regulation_ok(m: Mapping[str, Any], labels: Mapping[str, str], driven: str | None) -> bool:
    listed = set(_strs(m.get("regulations")))
    for lb, v in labels.items():
        if not lb.startswith("regulation:"):
            continue
        reg = lb.split(":", 1)[1]
        if v not in (("true", "false") if reg == driven or reg in listed else ("false",)):
            return False
    return True


def matches(m: Mapping[str, Any], tenant: str, lv: str, labels: Mapping[str, str]) -> bool:
    """Is a resource with these effective labels inside the mapping for label value `lv`?
    The released reconciler's `matches`, over lakehouse label names."""
    if "tenant" in labels and labels["tenant"] != tenant:
        return False
    if "zone" in labels and m.get("zones") is not None and labels["zone"] not in _strs(m["zones"]):
        return False
    label = str(m["label"])
    if label == "sensitivity":
        if labels.get("sensitivity") != lv:
            return False
    elif labels.get("sensitivity") not in _strs(m.get("sensitivity_values")):  # required (Rule 8)
        return False
    if label == "domain":
        if labels.get("domain") != lv:
            return False
    elif m.get("domains") is not None and labels.get("domain") not in _strs(m["domains"]):
        return False
    if label == "regulation" and f"regulation:{lv}" not in labels:
        return False
    return _regulation_ok(m, labels, lv if label == "regulation" else None)


def desired_grants(desired: Mapping[str, Any], tables: Sequence[Table]) -> list[NamedGrant]:
    """The released reconciler's `desired_grants` (terraform-aws-lakehouse v0.6.0), for
    `native_grant` mappings: DESCRIBE on each mapping zone's database with every tag value,
    and SELECT on the columns each group of tag values selects."""
    tenant = str(desired["tenant"])
    out: list[NamedGrant] = []
    for name, m in sorted(_o(desired.get("mappings")).items()):
        if m.get("method", "native_grant") != "native_grant":
            continue  # attribute roles are LF-TBAC grants the module makes with Terraform
        key = str(m["session_tag_key"])
        require = [
            (str(k), tuple(sorted(set(_strs(v)))))
            for k, v in sorted(_o(m.get("require_session_tags")).items())
        ]
        values = {str(tv): _strs(lvs) for tv, lvs in _o(m["values"]).items()}
        zones: list[str | None] = [*_strs(m["zones"])] if m.get("zones") is not None else [None]
        for z in zones:
            session = ((key, tuple(sorted(values))), *require)
            out.append(
                NamedGrant(z, None, None, ("DESCRIBE",), str(name), session, condition(tenant, session))
            )
        for t in tables:
            by_cols: dict[tuple[str, ...], list[str]] = {}
            for tv, lvs in values.items():
                cols = tuple(
                    c
                    for c, cl in sorted(t.columns.items())
                    if any(matches(m, tenant, lv, {**t.labels, **cl}) for lv in lvs)
                )
                if cols:
                    by_cols.setdefault(cols, []).append(tv)
            for cols, tvs in sorted(by_cols.items()):
                session = ((key, tuple(sorted(set(tvs)))), *require)
                out.append(
                    NamedGrant(
                        t.labels.get("zone"),
                        t.name,
                        cols,
                        ("SELECT",),
                        str(name),
                        session,
                        condition(tenant, session),
                    )
                )
    return out


# --------------------------------------------------------------------------- proof


@dataclass
class ReconcilerProof:
    status: ProofStatus
    tables: int = 0  # synthetic tables (label combinations)
    grants: int = 0
    requests: int = 0
    mismatches: list[str] = field(default_factory=list[str])  # the reconciler allows more: fails open
    narrower: list[str] = field(default_factory=list[str])  # the reconciler allows less: fails closed
    wider: list[tuple[str, str, str, str]] = field(default_factory=list[tuple[str, str, str, str]])

    def to_json(self) -> dict[str, Any]:
        return {
            "format": RECONCILER_FORMAT,
            "status": self.status.value,
            "assurance": "exhaustive (label lattice x declared session-tag values)",
            "tables": self.tables,
            "grants": self.grants,
            "requests": self.requests,
            "mismatches": self.mismatches[:50],
            "narrower": self.narrower[:50],
            "narrower_count": len(self.narrower),
        }


def lattice_tables(lh: LakehouseConfig, keys: Sequence[str], col_keys: Sequence[str],
                   points: Sequence[tuple[tuple[str, ...], str]],
                   columns: Mapping[str, Sequence[tuple[tuple[str, ...], str]]]) -> list[Table]:  # fmt: skip
    """The label lattice as the reconciler would see it."""
    label = {k: lh.label_of(k) for k in (*keys, *col_keys)}
    return [
        Table(
            tb,
            {label[k]: v for k, v in zip(keys, pv, strict=True)},
            {col: {label[k]: v for k, v in zip(col_keys, cv, strict=True)} for cv, col in columns[tb]},
        )
        for pv, tb in points
    ]


def render_grants(
    grants: Sequence[NamedGrant], lh: LakehouseConfig, src: Source, eligible: Sequence[str]
) -> str:
    """The grants as Cedar, for every eligible role (the grants go to `IAMPrincipals` with the
    tenant's eligibility tag; principal-tag conditions read as session attributes).

    Over-approximated: SELECT on columns allows every mapped action on those columns and on their
    table (Lake Formation shows a table to a principal with column permissions). The database
    DESCRIBE grants allow nothing the source names (no action applies to a database)."""
    cfg = src.cfg
    roles = [r for r in src.principals if cfg.arn(r) in set(eligible)]
    by_key = {st.key: st for st in lh.session.values()}
    out = ["// GENERATED: the reconciler's grants over the label lattice"]
    for n, g in enumerate(grants):
        if g.table is None:
            continue
        conds: list[str] = []
        for k, vs in g.session:
            st = by_key.get(k)
            if st is None:
                raise LakehouseError(f"reconciler grant {g.mapping}: session tag {k} is not declared")
            alts = [f"principal.{st.attribute} == {st.literal(v)}" for v in vs]
            cond = alts[0] if len(alts) == 1 else "(" + " || ".join(alts) + ")"
            conds.append(f"principal has {st.attribute} && {cond}" if st.optional else cond)
        for role in roles:
            for a in cfg.permissions:
                for lv in ("table", "column"):
                    if lv not in src.applies(a):
                        continue
                    if lv == "table":
                        res = [*conds, f"resource == {uid(cfg.types['table'], g.table)}"]
                    else:
                        cols = ", ".join(uid(cfg.types["column"], c) for c in g.columns or ())
                        res = [*conds, f"[{cols}].contains(resource)"]
                    if pol := permit(
                        f"reconciler.{n}.{role}.{a}.{lv}", cfg.scope(role), a, cfg.types[lv], res
                    ):
                        out.append(pol)
    return "\n\n".join(out) + "\n"


def _sessions(lh: LakehouseConfig) -> list[dict[str, object]]:
    """Every combination of declared tag values (and absence, for optional tags)."""
    axes: list[list[tuple[str, object] | None]] = []
    for st in lh.session.values():
        vals: list[tuple[str, object] | None] = [(st.attribute, st.values[tv]) for tv in st.values]
        axes.append([*vals, None] if st.optional else vals)
    return [dict(x for x in combo if x is not None) for combo in itertools.product(*axes)]


def prove_reconciler(
    tc: Toolchain, lh: LakehouseConfig, src: Source, desired: Mapping[str, Any], model: str,
    lattice: tuple[Sequence[str], Sequence[str], Sequence[tuple[tuple[str, ...], str]],
                   Mapping[str, Sequence[tuple[tuple[str, ...], str]]], list[dict[str, Any]]],
) -> ReconcilerProof:  # fmt: skip
    keys, col_keys, points, columns, syn = lattice
    tables = lattice_tables(lh, keys, col_keys, points, columns)
    grants = desired_grants(desired, tables)
    cfg = src.cfg
    pt, role_t = cfg.principal_type, str(cfg.role_type)
    shape = _o(_o(_o(_o(src.schema[""]["entityTypes"]).get(pt)).get("shape")).get("attributes"))
    base = sample_attrs(shape, src, False)
    users: list[dict[str, Any]] = []
    for role in src.principals:
        for n, s in enumerate(_sessions(lh)):
            attrs = {
                k: v for k, v in base.items() if k not in {st.attribute for st in lh.session.values()}
            } | s
            users.append({"uid": {"type": pt, "id": f"__recon__.{role}.{n}"}, "attrs": attrs,
                          "parents": [{"type": role_t, "id": role}]})  # fmt: skip
    known = [e for e in syn if e.get("attrs") is not None]
    reqs = [
        (str(u["uid"]["id"]), a, cfg.types[lv], rid)
        for u in users
        for a in cfg.permissions
        for lv in ("table", "column")
        if lv in src.applies(a)
        for rid in (
            [tb for _, tb in points] if lv == "table" else [c for tb in columns for _, c in columns[tb]]
        )
    ]
    with tempfile.TemporaryDirectory(prefix="authztools-reconciler-") as d:
        work = Path(d)
        ents = work / "entities.json"
        ents.write_text(json.dumps([*src.entities, *known, *users]))
        mf, rf = work / "model.cedar", work / "reconciler.cedar"
        mf.write_text(model)
        rf.write_text(render_grants(grants, lh, src, native_eligible(desired)))
        m = _decide(tc, mf, ents, src, reqs)
        r = _decide(tc, rf, ents, src, reqs)
    wider = [q for q in reqs if r[q] is not None and m[q] is None]  # fail open: refutes
    narrower = [q for q in reqs if r[q] is None and m[q] is not None]  # fail closed: access lost
    proof = ReconcilerProof(
        ProofStatus.PROVED if not wider else ProofStatus.REFUTED, len(tables), len(grants), len(reqs)
    )
    proof.wider = wider
    for q in wider:
        proof.mismatches.append(
            f"{q[0]} {q[1]} {q[2]}::{json.dumps(q[3])}: the reconciler allows, the model does not"
        )
    for q in narrower:
        proof.narrower.append(
            f"{q[0]} {q[1]} {q[2]}::{json.dumps(q[3])}: the model allows, the reconciler does not"
        )
    return proof


def _decide(
    tc: Toolchain, policies: Path, entities: Path, src: Source, reqs: list[tuple[str, str, str, str]]
) -> dict[tuple[str, str, str, str], tuple[str, ...] | None]:
    """decide_all in parallel chunks (one `cedar` process each)."""
    n = max(1, min(WORKERS, len(reqs) // 500))
    chunks = [reqs[i::n] for i in range(n)]
    out: dict[tuple[str, str, str, str], tuple[str, ...] | None] = {}
    with ThreadPoolExecutor(max_workers=n) as pool:

        def run(
            c: list[tuple[str, str, str, str]],
        ) -> dict[tuple[str, str, str, str], tuple[str, ...] | None]:
            return decide_all(tc, policies, entities, src.cfg, c)

        for part in pool.map(run, chunks):
            out |= part
    return out


# --------------------------------------------------------------------------- desired.json


DESIRED_FIELDS = (
    "session_tag_key", "label", "values", "zones", "eligible_principals", "sensitivity_values",
    "regulations", "domains", "require_session_tags", "row_filter",
)  # fmt: skip


def _sorted(v: object) -> list[str] | None:
    return None if v is None else sorted(set(_strs(v)))


def desired_mapping(m: Mapping[str, Any], tenant_zones: Sequence[str] | None) -> dict[str, Any]:
    """A mapping as the tenant module renders it into desired.json (v0.6.0 locals): its fields
    only, omitted zones as the tenant's zones, and values, lists and sets normalised."""
    label = str(m.get("label"))
    zones = m.get("zones")
    return {
        "session_tag_key": m.get("session_tag_key"),
        "label": label,
        "values": {str(tv): sorted(set(_strs(lv))) for tv, lv in _o(m.get("values")).items()},
        "zones": _sorted(zones if zones is not None else tenant_zones),
        "eligible_principals": _sorted(m.get("eligible_principals")) or [],
        "sensitivity_values": None if label == "sensitivity" else _sorted(m.get("sensitivity_values")),
        "regulations": _sorted(m.get("regulations")) or [],
        "domains": _sorted(m.get("domains")),
        "require_session_tags": {
            str(k): sorted(set(_strs(v))) for k, v in _o(m.get("require_session_tags")).items()
        },
        "row_filter": m.get("row_filter"),
    }


def _proved(plan: Mapping[str, Any], account: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
    """The proved native mappings: the plan's, then the account state's."""
    out: dict[str, dict[str, Any]] = {
        str(m["name"]): {k: v for k, v in _o(m).items() if k not in ("name", "source_rules")}
        for m in cast("list[dict[str, Any]]", plan.get("mappings") or [])
        if _o(m).get("method", plan.get("method")) == "native_grant"
    }
    for n, m in _o(_o(account).get("attribute_mappings")).items():
        if _o(m).get("method", "native_grant") == "native_grant":
            out.setdefault(str(n), _o(m))
    return out


def check_desired(
    desired: Mapping[str, Any], plan: Mapping[str, Any], account: Mapping[str, Any] | None
) -> list[str]:
    """Problems with a module-rendered desired.json (terraform-aws-lakehouse v0.6.0): the plan's
    proofs must have passed, and the file must carry this tenant, its eligibility tag, and
    exactly the proved native mappings (the plan's and the account state's). Other keys
    (catalog ids, LF-tag keys, name prefix) are not checked."""
    from authztools.translate.lakehouse.translator import proof_gates  # noqa: PLC0415 - import cycle

    problems = [f"the plan is not proved: {g}" for g in proof_gates(plan)]
    tenant = str(plan.get("tenant"))
    if desired.get("tenant") != tenant:
        problems.append(f"desired.json is for tenant {desired.get('tenant')!r}, the plan for {tenant!r}")
    if "version" in desired and desired["version"] != 1:
        problems.append(f"desired.json version {desired['version']!r} is not 1")
    if "eligibility_tag" in desired and desired["eligibility_tag"] != eligibility_tag(tenant):
        problems.append(
            f"desired.json eligibility_tag {desired['eligibility_tag']!r} is not {eligibility_tag(tenant)!r}"
        )
    tenant_zones = sorted(_o(desired.get("zones"))) if "zones" in desired else None
    proved = {n: desired_mapping(m, tenant_zones) for n, m in _proved(plan, account).items()}
    got = {
        str(n): desired_mapping(_o(m), tenant_zones)
        for n, m in _o(desired.get("mappings")).items()
        if _o(m).get("method", "native_grant") == "native_grant"
    }
    for n in sorted(set(got) - set(proved)):
        problems.append(f"desired.json mapping {n} is not proved (not in the plan or the account state)")
    for n in sorted(set(proved) - set(got)):
        problems.append(f"desired.json lacks the proved mapping {n} (access is lost, not gained)")
    for n in sorted(set(got) & set(proved)):
        if diff := sorted(k for k in DESIRED_FIELDS if got[n][k] != proved[n][k]):
            problems.append(f"desired.json mapping {n} differs from the proved one ({', '.join(diff)})")
    return problems


def desired_from_plan(
    plan: Mapping[str, Any], account: Mapping[str, Any] | None = None, zones: Sequence[str] | None = None
) -> dict[str, Any]:
    """The part of desired.json the proofs depend on: the tenant, its eligibility tag, and the
    proved native mappings as the module renders them (omitted zones are the tenant's
    `zones`, when known)."""
    tenant = str(plan.get("tenant"))
    maps = {n: desired_mapping(m, zones) for n, m in _proved(plan, account).items()}
    out: dict[str, Any] = {"version": 1, "tenant": tenant, "eligibility_tag": eligibility_tag(tenant)}
    return out | {"mappings": maps}


__all__: Sequence[str] = (
    "RECONCILER_FORMAT",
    "NamedGrant",
    "ReconcilerProof",
    "Table",
    "check_desired",
    "condition",
    "desired_from_plan",
    "desired_grants",
    "desired_mapping",
    "eligibility_tag",
    "matches",
    "native_eligible",
    "prove_reconciler",
    "render_grants",
)

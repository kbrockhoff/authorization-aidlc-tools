"""The lakehouse reconciler's grant algorithm, and its proof (authztools-ngl.10).

Under `native_grant` the module's reconciler Lambda makes the grants at run time, from
`desired.json` and the live table and column LF-tags (004 plan, "ABAC reconciler",
steps 3 and 4). So the attested tfvars file is not the grant set Lake Formation
enforces (integration analysis D10). This module:

1. **Implements the algorithm as specified**, as a reference (`desired_grants`): for
   each native mapping, eligible principal and table of the tenant,
   - the tag values whose translated labels the table's effective labels match
     (driven label among the value's translations; sensitivity, domains and zones
     within the static dimensions; data labelled yes for a regulation only if the
     mapping lists it; the tenant term);
   - DESCRIBE on the table, conditioned on those tag values (R2);
   - SELECT on `TableWithColumns` for the columns whose effective labels (the
     table's, overridden by the column's own) match, one grant per distinct column
     set, conditioned on the tag values that select it (R4);
   - the condition `context.iam.principalTags.hasTag("K") && [...].contains(
     context.iam.principalTags.getTag("K"))` for the driving tag and each
     `require_session_tags` entry, ending with the ownership marker (R1, R5).

2. **Proves it once per plan** (`prove_reconciler`): the algorithm runs on the label
   lattice, one synthetic table per combination of database and table label values
   with one column per combination of column label values, so on every table the
   reconciler could ever see, not only the snapshot's. Its grants, as Cedar
   named-resource permits, must allow nothing the lakehouse model denies for every
   eligible role, every combination of declared session-tag values (and absent
   optional tags), every mapped action, and every synthetic table and column. Then
   reconciler grants => model, and I6 proves model => source, so the reconciler's
   output never allows more than the source. Where the model allows more (a table
   none of whose columns match gets no SELECT), access is lost, not gained: those
   requests are reported. Rows are read through table grants in both, so they are
   not compared separately.

3. **Checks `desired.json`** (`check_desired`): the file the module renders into the
   reconciler package must carry this tenant and exactly the proved native mappings
   (the plan's and the account state's). It is then an attested subject.

What stays outside: the reconciler code itself (its unit tests and the 004
equivalence harness compare it with `desired_grants`), Lake Formation's evaluation
of the condition (sandbox S1), and the live tags matching the catalog's labels
(the data binding I6 already assumes).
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
    principal: str
    table: str
    columns: tuple[str, ...] | None  # None: the table itself (DESCRIBE)
    permissions: tuple[str, ...]
    mapping: str
    session: tuple[tuple[str, tuple[str, ...]], ...]  # (tag key, values): the driving tag first
    condition: str


def condition(tenant: str, session: Sequence[tuple[str, Sequence[str]]]) -> str:
    """The Lake Formation grant condition, ending with the ownership marker."""
    parts = [
        f"{TAGS}.hasTag({json.dumps(k)}) && {json.dumps(list(vs))}.contains({TAGS}.getTag({json.dumps(k)}))"
        for k, vs in session
    ]
    return " && ".join([*parts, marker(tenant)])


def matches(m: Mapping[str, Any], tenant: str, tv: str, labels: Mapping[str, str]) -> bool:
    """Do these effective labels fall in the mapping's box for tag value `tv`?"""
    driven = str(m["label"])
    regs = set(_strs(m.get("regulations")))
    for lb, v in labels.items():
        if lb == driven:
            ok = v in _strs(_o(m["values"]).get(tv))
        elif lb == "sensitivity":
            ok = m.get("sensitivity_values") is None or v in _strs(m["sensitivity_values"])
        elif lb == "domain":
            ok = m.get("domains") is None or v in _strs(m["domains"])
        elif lb == "zone":
            ok = m.get("zones") is None or v in _strs(m["zones"])
        elif lb == "tenant":
            ok = v == tenant
        elif lb.startswith("regulation:"):
            ok = v != "true" or lb.split(":", 1)[1] in regs
        else:
            ok = True
        if not ok:
            return False
    return True


def desired_grants(desired: Mapping[str, Any], tables: Sequence[Table]) -> list[NamedGrant]:
    """Steps 3 and 4 of the reconciler, for `native_grant` mappings."""
    tenant = str(desired["tenant"])
    out: list[NamedGrant] = []
    for name, m in sorted(_o(desired.get("mappings")).items()):
        if m.get("method", "native_grant") != "native_grant":
            continue  # attribute roles are LF-TBAC grants the module makes with Terraform
        key = str(m["session_tag_key"])
        require = [(str(k), _strs(v)) for k, v in sorted(_o(m.get("require_session_tags")).items())]
        tvs = sorted(_o(m["values"]))
        for t in tables:
            on_table = [tv for tv in tvs if matches(m, tenant, tv, t.labels)]
            if not on_table:
                continue
            by_cols: dict[tuple[str, ...], list[str]] = {}
            for tv in on_table:
                cols = tuple(
                    c for c, cl in sorted(t.columns.items()) if matches(m, tenant, tv, {**t.labels, **cl})
                )
                if cols:
                    by_cols.setdefault(cols, []).append(tv)
            for p in _strs(m.get("eligible_principals")):
                session = ((key, tuple(on_table)), *((k, tuple(v)) for k, v in require))
                out.append(
                    NamedGrant(p, t.name, None, ("DESCRIBE",), str(name), session, condition(tenant, session))
                )
                for cols, sel in sorted(by_cols.items()):
                    session = ((key, tuple(sel)), *((k, tuple(v)) for k, v in require))
                    out.append(
                        NamedGrant(
                            p, t.name, cols, ("SELECT",), str(name), session, condition(tenant, session)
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


def render_grants(grants: Sequence[NamedGrant], lh: LakehouseConfig, src: Source) -> str:
    """Named-resource grants as Cedar (principal-tag conditions read as session attributes)."""
    cfg = src.cfg
    roles = {cfg.arn(r): r for r in src.principals}
    by_key = {st.key: st for st in lh.session.values()}
    describe = [a for a in cfg.permissions if a == lh.describe_action]
    select = [a for a in cfg.permissions if a not in describe] or list(cfg.permissions)
    out = ["// GENERATED: the reconciler's named grants over the label lattice"]
    for n, g in enumerate(grants):
        role = roles.get(g.principal)
        if role is None:
            continue  # a principal the source does not know: nothing to compare (I6 refutes it)
        conds: list[str] = []
        for k, vs in g.session:
            st = by_key.get(k)
            if st is None:
                raise LakehouseError(f"reconciler grant {g.mapping}: session tag {k} is not declared")
            alts = [f"principal.{st.attribute} == {st.literal(v)}" for v in vs]
            cond = alts[0] if len(alts) == 1 else "(" + " || ".join(alts) + ")"
            conds.append(f"principal has {st.attribute} && {cond}" if st.optional else cond)
        if g.columns is None:  # DESCRIBE on the table
            acts = [(a, "table") for a in (describe or list(cfg.permissions))]
        else:  # SELECT on TableWithColumns: those columns (read and seen), and the table read
            acts = [(a, "column") for a in cfg.permissions] + [(a, "table") for a in select]
        for a, lv in acts:
            if lv not in src.applies(a):
                continue
            if lv == "table":
                res = [*conds, f"resource == {uid(cfg.types['table'], g.table)}"]
            else:
                res = [
                    *conds,
                    f"[{', '.join(uid(cfg.types['column'], c) for c in g.columns or ())}].contains(resource)",
                ]
            if pol := permit(f"reconciler.{n}.{a}.{lv}", cfg.scope(role), a, cfg.types[lv], res):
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
        rf.write_text(render_grants(grants, lh, src))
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


def check_desired(
    desired: Mapping[str, Any], plan: Mapping[str, Any], account: Mapping[str, Any] | None
) -> list[str]:
    """Problems with a module-rendered desired.json: tenant and native mappings must be
    exactly the proved ones (the plan's and the account state's), and the plan's proofs
    must have passed."""
    from authztools.translate.lakehouse.translator import proof_gates  # noqa: PLC0415 - import cycle

    problems = [f"the plan is not proved: {g}" for g in proof_gates(plan)]
    tenant = plan.get("tenant")
    if desired.get("tenant") != tenant:
        problems.append(f"desired.json is for tenant {desired.get('tenant')!r}, the plan for {tenant!r}")
    proved: dict[str, dict[str, Any]] = {
        str(m["name"]): {k: v for k, v in _o(m).items() if k not in ("name", "source_rules")}
        for m in cast("list[dict[str, Any]]", plan.get("mappings") or [])
        if _o(m).get("method", plan.get("method")) == "native_grant"
    }
    for n, m in _o(_o(account).get("attribute_mappings")).items():
        if _o(m).get("method", "native_grant") == "native_grant":
            proved.setdefault(str(n), _o(m))
    got = {
        str(n): _o(m)
        for n, m in _o(desired.get("mappings")).items()
        if _o(m).get("method", "native_grant") == "native_grant"
    }
    for n in sorted(set(got) - set(proved)):
        problems.append(f"desired.json mapping {n} is not proved (not in the plan or the account state)")
    for n in sorted(set(proved) - set(got)):
        problems.append(f"desired.json lacks the proved mapping {n} (access is lost, not gained)")
    for n in sorted(set(got) & set(proved)):
        if got[n] != proved[n]:
            problems.append(f"desired.json mapping {n} differs from the proved one")
    return problems


def desired_from_plan(plan: Mapping[str, Any], account: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The mapping part of desired.json for this plan (what the module must render)."""
    maps = {
        str(m["name"]): {k: v for k, v in _o(m).items() if k not in ("name", "source_rules")}
        for m in cast("list[dict[str, Any]]", plan.get("mappings") or [])
        if _o(m).get("method", plan.get("method")) == "native_grant"
    }
    for n, m in _o(_o(account).get("attribute_mappings")).items():
        if _o(m).get("method", "native_grant") == "native_grant":
            maps.setdefault(str(n), _o(m))
    return {"tenant": plan.get("tenant"), "mappings": maps}


__all__: Sequence[str] = (
    "RECONCILER_FORMAT",
    "NamedGrant",
    "ReconcilerProof",
    "Table",
    "check_desired",
    "condition",
    "desired_from_plan",
    "desired_grants",
    "matches",
    "prove_reconciler",
    "render_grants",
)

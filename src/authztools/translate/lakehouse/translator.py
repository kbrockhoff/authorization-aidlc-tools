"""Source Cedar (data plane) -> terraform-aws-lakehouse `attribute_mappings`
(authztools-ngl.4, ADR-0004).

In a lakehouse account the module and its reconciler are the only writers
of Lake Formation resources. This target writes none: it compiles the
policy into the tenant's attribute mappings, generated tfvars JSON that
the module turns into attribute roles or conditioned (`native_grant`)
grants.

Method, per eligible role (users in a shared IAM role) and session tag:

1. The lakehouse labels (`domain`, `sensitivity`, `regulation:<r>`) form
   a finite lattice of synthetic catalog resources, as in the
   `lakeformation` target.
2. For every IdP tag value, the policies are specialised: every read of
   `principal.<attribute>` becomes the value the tag encodes. Cedar's
   type-aware partial evaluation then decides every lattice point for a
   member of the role whose other attributes are unknown. A point is
   allowed for that tag value only if it is allowed for every value of
   the other attributes, and for every mapped action (the module grants
   SELECT and DESCRIBE together).
3. Per tag value, the allowed points are packed into boxes. The driven
   label varies with the tag value; every other label is a static
   dimension of the mapping (`sensitivity_values`, `domains`,
   `regulations`). Boxes with equal static dimensions become one mapping.
4. I6: the mappings, re-expressed as Cedar with the module's semantics
   (`principal in Role && principal.<attribute> == <value> && labels`),
   plus binding assumptions, are proved by SymCC to imply the source.

Rules the mappings cannot express are not granted (fail closed) and are
reported: rules that combine two session attributes (authztools-ngl.5),
writes (the module is read-only), and points a mapping cannot select,
such as "only data under regulation r".
"""

from __future__ import annotations

import itertools
import json
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import yaml

from authztools.ir.policy import Rule
from authztools.toolchain import Decision, Env, ProofStatus, Toolchain
from authztools.translate.lakeformation.translator import (
    RESIDUAL_ATTR,
    Source,
    decide_all,
    i6_envs,
    lattice,
    load_source,
    member_id,
    pack,
    permit,
    render_bindings,
    sample_attrs,
    scope_actions,
    session_tag_assumption,
    tag_cond,
    tag_of,
    uid,
)
from authztools.translate.lakehouse.config import (
    LakehouseConfig,
    LakehouseError,
    SessionTag,
    lakeformation_text,
    load_config,
)
from authztools.verify.counterexample import CounterexampleError, Minimised, Replay, minimise

MODEL_AND_BINDINGS = "lakehouse_model+bindings.cedar"  # the left-hand side of the I6 implication
FORMAT = "authztools/lakehouse-abac-plan/1"

Point = tuple[str, ...]  # tag values, in the order of the lattice keys (table, then column keys)


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def tfvars_path(tenant: str) -> str:
    return f"tenants/{tenant}.abac.auto.tfvars.json"


# --------------------------------------------------------------------------- plan


@dataclass(frozen=True)
class AttributeMapping:
    """One lakehouse attribute mapping (module variable `attribute_mappings` entry)."""

    name: str
    attribute: str  # Cedar principal attribute (its session tag: config.session[attribute])
    label: str  # driven lakehouse label: domain | sensitivity
    values: tuple[tuple[str, tuple[str, ...]], ...]  # IdP tag value -> label values
    statics: tuple[tuple[str, tuple[str, ...]], ...]  # LF tag key -> allowed values (other labels)
    roles: tuple[str, ...]  # eligible Role ids
    source_rules: tuple[str, ...]


@dataclass
class LakehousePlan:
    config: LakehouseConfig
    mappings: list[AttributeMapping]
    report: list[dict[str, Any]]
    gaps: list[str]  # fail-closed: the source allows, the mappings do not
    model: str = ""
    bindings: str = ""
    i6: ProofStatus | None = None
    i6_failing: list[str] = field(default_factory=list[str])
    i6_envs: list[Env] = field(default_factory=list[Env])
    i6_seconds: float = 0.0
    i6_counterexamples: list[tuple[Env, Minimised]] = field(default_factory=list[tuple[Env, Minimised]])
    completeness: dict[str, Any] | None = None
    # snapshot requests (user id, action, resource type, resource id) the mappings allow
    allowed: set[tuple[str, str, str, str]] = field(default_factory=set[tuple[str, str, str, str]])

    def tfvars(self) -> dict[str, Any]:
        c = self.config
        return {c.variable: {c.tenant: {m.name: self._mapping(m) for m in self.mappings}}}

    def _mapping(self, m: AttributeMapping) -> dict[str, Any]:
        c = self.config
        st = c.session[m.attribute]
        d: dict[str, Any] = {
            "session_tag_key": st.key,
            "label": m.label,
            "values": {tv: list(lv) for tv, lv in m.values},
        }
        if c.zones is not None:
            d["zones"] = list(c.zones)
        d["eligible_principals"] = [c.lf.arn(r) for r in m.roles]
        d["method"] = c.method
        regulations: list[str] = []
        for key, vals in m.statics:
            label = c.label_of(key)
            if label == "sensitivity":
                d["sensitivity_values"] = list(vals)
            elif label == "domain":
                if set(vals) != set(tag_of(c.lf, key).values):
                    d["domains"] = list(vals)
            elif "true" in vals:  # regulation:<r>: data labelled yes is readable
                regulations.append(label.split(":", 1)[1])
        d["regulations"] = sorted(regulations)
        d["trusted_tag_sources"] = [st.source]
        return d

    def to_json(self) -> dict[str, Any]:
        c = self.config
        return {
            "format": FORMAT,
            "tenant": c.tenant,
            "method": c.method,
            "output": tfvars_path(c.tenant),
            "labels": dict(c.labels),
            "mappings": [
                {"name": m.name, "source_rules": list(m.source_rules), **self._mapping(m)}
                for m in self.mappings
            ],
            "translation_report": self.report,
            "completeness_gaps": self.gaps,
            "trust_base": self.trust_base(),
            "I6": None
            if self.i6 is None
            else {"status": self.i6.value, "failing": self.i6_failing, "completeness": self.completeness},
        }

    def trust_base(self) -> list[dict[str, str]]:
        c = self.config
        enc = "; ".join(
            f"{st.key} -> {st.attribute} ({', '.join(f'{tv}={st.literal(tv)}' for tv in st.values)})"
            for st in c.session.values()
        )
        return [
            {"kind": "platform-model", "text": MODULE_MODEL},
            {
                "kind": "platform-model",
                "text": "no other grant reaches the tenant's data: static personas, other mappings and "
                "hand-made grants are outside the proof until account state covers them (authztools-ngl.9)",
            },
            {
                "kind": "data-binding",
                "text": "the catalog resources carry exactly the snapshot's labels; each IAM session is "
                f"exactly one {c.lf.role_type}; users' attributes are not pinned (every value)",
            },
            {"kind": "data-binding", "text": f"session tag values encode Cedar attributes as listed: {enc}"},
            {"kind": "data-binding", "text": session_tag_assumption(c.lf)},
        ]

    def write(self, out: Path) -> None:
        out.mkdir(parents=True, exist_ok=True)
        (out / "lakehouse-plan.json").write_text(json.dumps(self.to_json(), indent=2) + "\n")
        (out / "lakehouse_model.cedar").write_text(self.model)
        (out / "lakehouse_bindings.cedar").write_text(self.bindings)
        (out / MODEL_AND_BINDINGS).write_text(self.model + "\n" + self.bindings)
        f = out / tfvars_path(self.config.tenant)
        f.unlink(missing_ok=True)  # never leave stale deployable output behind
        if self.i6 is not ProofStatus.PROVED:
            if f.parent.is_dir() and not any(f.parent.iterdir()):
                f.parent.rmdir()
            return
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps(self.tfvars(), indent=2) + "\n")


MODULE_MODEL = (
    "terraform-aws-lakehouse 004 semantics: a mapping lets a session of an eligible principal whose tag "
    "carries a listed value SELECT and DESCRIBE the tenant's tables and columns in the mapping zones "
    "whose driven label is one of the value's translations and whose other labels are within the "
    "static dimensions (data labelled yes for a regulation only if the regulation is listed); column "
    "labels are honoured as for a static reader; a session without the tag, or with an unlisted value, "
    "gets nothing; every grant carries the tenant term"
)


# --------------------------------------------------------------------------- specialisation


def specialise(est: dict[str, Any], attribute: str, value: object) -> dict[str, Any]:
    """The policy set with `principal.<attribute>` replaced by `value` (`has` by true)."""

    def sub(n: object) -> object:
        if isinstance(n, dict):
            d = cast("dict[str, Any]", n)
            if len(d) == 1:
                for op, rep in ((".", value), ("has", True)):
                    e = _o(d.get(op))
                    if e.get("left") == {"Var": "principal"} and e.get("attr") == attribute:
                        return {"Value": rep}
            return {k: sub(v) for k, v in d.items()}
        if isinstance(n, list):
            return [sub(x) for x in cast("list[object]", n)]
        return n

    return cast("dict[str, Any]", sub(est))


# --------------------------------------------------------------------------- compile


@dataclass
class _Lattice:
    keys: list[str]  # table-level keys (database and table tags)
    col_keys: list[str]
    points: list[tuple[Point, str]]  # table point -> synthetic table id
    columns: dict[str, list[tuple[Point, str]]]  # synthetic table -> (column point, column id)
    entities: list[dict[str, Any]]


Req = tuple[str, str, str, str]  # role, action, resource type, resource id


def _requests(src: Source, lat: _Lattice, role: str) -> list[Req]:
    cfg = src.cfg
    out: list[Req] = []
    for a in cfg.permissions:
        lv = src.applies(a)
        for _, tb in lat.points:
            out.append((role, a, cfg.types["table"], tb))
            if "column" in lv:
                out += [(role, a, cfg.types["column"], col) for _, col in lat.columns[tb]]
    return out


@dataclass
class _Decided:
    allowed: dict[tuple[str, str, str], set[Point]]  # (role, attribute, tag value) -> points
    why: dict[tuple[str, str, str], set[str]]
    gaps: list[str]


def _points_for(
    src: Source, lat: _Lattice, dec: dict[Req, Decision], role: str, defaults: Point
) -> tuple[set[Point], list[str]]:
    """Points allowed for every mapped action (the module grants them together)."""
    cfg = src.cfg
    all_cols = list(itertools.product(*(tag_of(cfg, k).values for k in lat.col_keys)))
    per_action: list[set[Point]] = []
    partial: list[str] = []
    for a in cfg.permissions:
        lv = src.applies(a)
        pts: set[Point] = set()
        for pv, tb in lat.points:
            if dec[(role, a, cfg.types["table"], tb)] is not Decision.ALLOW:
                continue
            if "column" not in lv:
                pts.update((*pv, *cv) for cv in all_cols)
                continue
            ok = [
                cv
                for cv, col in lat.columns[tb]
                if dec[(role, a, cfg.types["column"], col)] is Decision.ALLOW
            ]
            if defaults not in ok:
                partial.append(f"{a} {dict(zip(lat.keys, pv, strict=True))}: columns only")
                continue
            pts.update((*pv, *cv) for cv in ok)
        per_action.append(pts)
    both: set[Point] = set(per_action[0]) if per_action else set()
    union: set[Point] = set()
    for pts in per_action:
        both &= pts
        union |= pts
    if union - both:
        partial.append(f"{len(union - both)} point(s) allowed for some mapped actions only")
    return both, partial


def _decide(
    tc: Toolchain, src: Source, lh: LakehouseConfig, schema: Path, policies: Path, lat: _Lattice,
    workdir: Path,
) -> _Decided:  # fmt: skip
    cfg = src.cfg
    role_t, pt = str(cfg.role_type), cfg.principal_type
    members = [
        {"uid": {"type": pt, "id": member_id(r)}, "attrs": None, "parents": [{"type": role_t, "id": r}]}
        for r in src.principals
    ]
    tf = workdir / "lakehouse_tpe_entities.json"
    tf.write_text(json.dumps(src.entities + lat.entities + members))
    defaults = tuple(str(tag_of(cfg, k).default) for k in lat.col_keys)
    out = _Decided({}, {}, [])
    est = tc.cedar.translate_policy(policies)
    for n, (attr, st) in enumerate(sorted(lh.session.items())):
        for m, (tv, cv) in enumerate(st.values.items()):
            pf = workdir / f"lakehouse_policies_{n}_{m}.json"
            pf.write_text(json.dumps(specialise(est, attr, cv)))
            for role in src.principals:
                dec: dict[Req, Decision] = {}
                depends: set[str] = set()
                for r in _requests(src, lat, role):
                    res = tc.cedar.tpe(
                        schema, pf, tf, pt, uid("Action", r[1]), r[2],
                        principal_eid=member_id(role), resource_eid=r[3], policy_format="json",
                    )  # fmt: skip
                    if res.decision is Decision.ERROR:
                        msg = "; ".join(x for d in res.diagnostics for x in d.flatten())
                        raise LakehouseError(f"cedar tpe failed for {r} with {attr}={tv!r}: {msg}")
                    dec[r] = res.decision
                    if res.decision is Decision.UNKNOWN:
                        depends |= {
                            a for x in res.live_residuals() for a in RESIDUAL_ATTR.findall(x.condition)
                        }
                pts, partial = _points_for(src, lat, dec, role, defaults)
                out.allowed[(role, attr, tv)] = pts
                who = f"{cfg.role_type}::{json.dumps(role)} {st.key}={tv!r}"
                if depends:
                    out.gaps.append(
                        f"{who}: some points also depend on {', '.join(sorted(depends))}; not granted "
                        "(rules combining session attributes: authztools-ngl.5)"
                    )
                out.gaps += [
                    f"{who}: {p}; not granted (a mapping grants read and describe together)" for p in partial
                ]
    out.why = _why(tc, src, lh, lat, policies, out.allowed, workdir)
    return out


def _why(
    tc: Toolchain, src: Source, lh: LakehouseConfig, lat: _Lattice, policies: Path,
    allowed: dict[tuple[str, str, str], set[Point]], workdir: Path,
) -> dict[tuple[str, str, str], set[str]]:  # fmt: skip
    """Traceability: rules that allow the granted table points for members with
    the tag value and two contrasting samples of every other attribute."""
    cfg = src.cfg
    pt, role_t = cfg.principal_type, str(cfg.role_type)
    shape = _o(_o(_o(_o(src.schema[""]["entityTypes"]).get(pt)).get("shape")).get("attributes"))
    tables = {pv: tb for pv, tb in lat.points}
    nk = len(lat.keys)
    out: dict[tuple[str, str, str], set[str]] = {}
    for key, pts in allowed.items():
        role, attr, tv = key
        reqs: set[tuple[str, str, str]] = set()
        for p in pts:
            tb = tables[p[:nk]]
            for a in cfg.permissions:
                reqs.add((a, cfg.types["table"], tb))
                if "column" in src.applies(a):
                    reqs |= {(a, cfg.types["column"], col) for cv, col in lat.columns[tb] if cv == p[nk:]}
        if not reqs:
            continue
        member = uid(pt, member_id(role))
        batch = [(member, uid("Action", a), uid(t, rid)) for a, t, rid in sorted(reqs)]
        found: list[list[set[str]]] = []
        for hi in (False, True):
            attrs = sample_attrs(shape, src, hi) | {attr: lh.session[attr].values[tv]}
            ef = workdir / "lakehouse_member_entities.json"
            ent = {
                "uid": {"type": pt, "id": member_id(role)},
                "attrs": attrs,
                "parents": [{"type": role_t, "id": role}],
            }
            ef.write_text(json.dumps([*src.entities, *lat.entities, ent]))
            res = tc.cedar.authorize_batch(policies, ef, batch)
            found.append([set(r.determining_policies) for r in res])
        rules: set[str] = set()
        for lo, hi_ in zip(*found, strict=True):
            rules |= lo & hi_ or lo | hi_
        out[key] = rules
    return out


def _mappings(
    src: Source, lh: LakehouseConfig, lat: _Lattice, d: _Decided
) -> tuple[list[AttributeMapping], list[str]]:
    cfg = src.cfg
    all_keys = lat.keys + lat.col_keys
    order = {k: tag_of(cfg, k).values for k in all_keys}
    regs = set(lh.regulations.values())
    gaps: list[str] = []
    # (attribute, statics) -> role -> tag value -> driven values ; and source rules
    groups: dict[tuple[str, tuple[tuple[str, tuple[str, ...]], ...]], dict[str, dict[str, set[str]]]] = {}
    rules: dict[tuple[str, tuple[tuple[str, tuple[str, ...]], ...]], set[str]] = {}
    for (role, attr, tv), pts in sorted(d.allowed.items()):
        dkey = lh.labels[lh.session[attr].drives]
        for box in pack(pts, all_keys):
            if any(box[k] == ["true"] for k in regs):  # "only data under regulation r": not selectable
                gaps.append(
                    f"{cfg.role_type}::{json.dumps(role)} {attr}={tv!r} {box}: allowed only on data labelled "
                    "yes for a regulation; a mapping cannot select that, not granted"
                )
                continue
            statics = tuple((k, tuple(v for v in order[k] if v in box[k])) for k in all_keys if k != dkey)
            g = groups.setdefault((attr, statics), {}).setdefault(role, {})
            g.setdefault(tv, set()).update(box[dkey])
            rules.setdefault((attr, statics), set()).update(d.why.get((role, attr, tv), set()))
    merged: dict[tuple[str, Any, Any], set[str]] = {}  # same mapping content for several roles
    for (attr, statics), per_role in groups.items():
        for role, vals in per_role.items():
            dkey = lh.labels[lh.session[attr].drives]
            content = tuple((tv, tuple(v for v in order[dkey] if v in vals[tv])) for tv in sorted(vals))
            merged.setdefault((attr, statics, content), set()).add(role)
    out: list[AttributeMapping] = []
    for n, ((attr, statics, content), roles) in enumerate(
        sorted(merged.items(), key=lambda x: json.dumps(x[0])), 1
    ):
        out.append(
            AttributeMapping(
                name=f"authztools_{attr}_{n}",
                attribute=attr,
                label=lh.session[attr].drives,
                values=content,
                statics=statics,
                roles=tuple(sorted(roles)),
                source_rules=tuple(sorted(rules[(attr, statics)])),
            )
        )
    return out, gaps


# --------------------------------------------------------------------------- module semantics (Cedar)


def _principal_cond(st: SessionTag, tag_value: str) -> str:
    cond = f"principal.{st.attribute} == {st.literal(tag_value)}"
    return f"principal has {st.attribute} && {cond}" if st.optional else cond


def render_model(plan: LakehousePlan, src: Source) -> str:
    lh, cfg = plan.config, src.cfg
    out = ["// GENERATED: lakehouse attribute mappings as Cedar (trust base: lakehouse module model)"]
    for m in plan.mappings:
        st = lh.session[m.attribute]
        dkey = lh.labels[m.label]
        for role in m.roles:
            for i, (tv, dvals) in enumerate(m.values):
                labels = [(dkey, dvals), *m.statics]
                for a in cfg.permissions:
                    for lv in sorted(src.applies(a)):
                        conds = [_principal_cond(st, tv)]
                        conds += [tag_cond(cfg, tag_of(cfg, k), lv, vals) for k, vals in labels]
                        pol = permit(
                            f"lakehouse.{m.name}.{role}.{i}.{a}.{lv}",
                            cfg.scope(role),
                            a,
                            cfg.types[lv],
                            conds,
                        )
                        if pol:
                            out.append(f"// {st.key}={json.dumps(tv)}\n{pol}")
    return "\n\n".join(out) + "\n"


# --------------------------------------------------------------------------- I6 and completeness


def prove_i6(
    tc: Toolchain, plan: LakehousePlan, src: Source, schema: Path, policies: Path, workdir: Path
) -> None:
    lhs = workdir / MODEL_AND_BINDINGS
    lhs.write_text(plan.model + "\n" + plan.bindings)
    v = tc.cedar.validate(schema, lhs, strict=True)
    if not v.valid:  # a rendering bug, not a property of the source
        msg = "; ".join(m for d in v.diagnostics for m in d.flatten())
        raise LakehouseError(f"the generated lakehouse model does not validate against the schema: {msg}")
    statuses: set[ProofStatus] = set()
    plan.i6_envs = i6_envs(src)
    for env in plan.i6_envs:
        r = tc.cedar.implies(env, schema, lhs, policies)
        plan.i6_seconds += r.seconds
        statuses.add(r.status)
        if r.status is ProofStatus.PROVED:
            continue
        detail = ""
        if r.counterexample is not None:
            detail = f": {r.counterexample.principal} {r.counterexample.action} {r.counterexample.resource}"
        if r.status is ProofStatus.REFUTED and r.counterexample is not None:
            try:
                plan.i6_counterexamples.append(
                    (env, minimise(tc, Replay("implies", env, schema, (lhs, policies)), r.counterexample))
                )
            except CounterexampleError as e:
                detail += f" (not confirmed by the concrete evaluator: {e})"
        plan.i6_failing.append(f"{' '.join(env)} {r.status.value}{detail}")
    if not plan.i6_failing:
        plan.i6 = ProofStatus.PROVED
    elif statuses <= {ProofStatus.PROVED, ProofStatus.REFUTED}:
        plan.i6 = ProofStatus.REFUTED
    else:
        plan.i6 = ProofStatus.ERROR


def check_completeness(
    tc: Toolchain, plan: LakehousePlan, src: Source, policies: Path, entities: Path, workdir: Path
) -> dict[str, Any]:
    """Exhaustive over the snapshot's fixture users x mapped actions x catalog resources."""
    cfg = src.cfg
    model = workdir / "lakehouse_model.cedar"
    model.write_text(plan.model)
    reqs = [
        (u, a, cfg.types[lv], str(e["uid"]["id"]))
        for u, a in itertools.product(src.users, cfg.permissions)
        for lv in sorted(src.applies(a))
        for e in src.of_type(lv)
    ]
    s = decide_all(tc, policies, entities, cfg, reqs)
    m = decide_all(tc, model, entities, cfg, reqs)
    plan.allowed = {r for r in reqs if m[r] is not None}
    missed = [r for r in reqs if s[r] is not None and m[r] is None]
    by_rule: dict[str, list[dict[str, str]]] = {}
    for r in missed:
        req = {
            "principal": uid(cfg.principal_type, r[0]),
            "action": uid("Action", r[1]),
            "resource": uid(r[2], r[3]),
        }
        for rule in s[r] or ():
            by_rule.setdefault(rule, []).append(req)

    def show(r: tuple[str, str, str, str]) -> str:
        return f"{r[0]} {r[1]} {r[2]}::{json.dumps(r[3])}"

    return {
        "assurance": "exhaustive (snapshot)",
        "requests": len(reqs),
        "source_allows_lf_denies": [show(r) for r in missed],
        "lf_allows_source_denies": [show(r) for r in reqs if s[r] is None and m[r] is not None],
        "gaps_by_rule": by_rule,
    }


# --------------------------------------------------------------------------- report


def _report(
    src: Source, lh: LakehouseConfig, mappings: list[AttributeMapping], rules: list[Rule]
) -> list[dict[str, Any]]:
    cfg = src.cfg
    used = {r for m in mappings for r in m.source_rules}
    catalog = {cfg.types[lv] for lv in ("database", "table", "column", "row")}
    acts = _o(src.schema[""]["actions"])
    out: list[dict[str, Any]] = []
    for r in rules:
        rtype = r.resource.get("entity_type") or _o(r.resource.get("entity")).get("type")
        if rtype is not None and rtype not in catalog:
            continue
        scope = scope_actions(r, src)
        data = scope & set(lh.actions)
        other = {
            a
            for a in scope - data
            if set(_strs(_o(_o(acts.get(a)).get("appliesTo")).get("resourceTypes"))) & catalog
        }
        if data and r.effect == "forbid":
            out.append(
                {"rule": r.id, "status": "translated", "via": "narrowing: denied points are never mapped"}
            )
        elif data:
            ok = r.id in used
            via = "attribute mappings" if ok else "allows nothing a single-attribute mapping can express"
            out.append({"rule": r.id, "status": "translated" if ok else "not-granted", "via": via})
        elif other and r.effect == "forbid":
            out.append(
                {"rule": r.id, "status": "translated", "via": "absence of grants: mappings are read-only"}
            )
        elif other:
            out.append(
                {
                    "rule": r.id,
                    "status": "untranslatable",
                    "via": f"not emitted (fail closed): mappings are read-only; actions {sorted(other)}",
                }
            )
    return out


def _strs(v: object) -> list[str]:
    return [str(x) for x in cast("list[object]", v)] if isinstance(v, list) else []


# --------------------------------------------------------------------------- entry point


def _lattice_of(src: Source) -> _Lattice:
    keys, syn, points, columns = lattice(src)
    return _Lattice(
        keys=keys,
        col_keys=[t.key for t in src.cfg.tags_at("column")],
        points=[(p.values, p.table) for p in points],
        columns=columns,
        entities=syn,
    )


def translate(
    tc: Toolchain, schema: Path, policies: Path, entities: Path, config_text: str, *, prove: bool = True
) -> LakehousePlan:
    schema_json = tc.cedar.translate_schema(schema)
    lh = load_config(config_text, schema_json)
    src = load_source(tc, schema, policies, entities, lakeformation_text(_o(yaml.safe_load(config_text))))
    lat = _lattice_of(src)
    with tempfile.TemporaryDirectory(prefix="authztools-lakehouse-") as d:
        work = Path(d)
        decided = _decide(tc, src, lh, schema, policies, lat, work)
        mappings, gaps = _mappings(src, lh, lat, decided)
        plan = LakehousePlan(lh, mappings, _report(src, lh, mappings, src.rules), decided.gaps + gaps)
        plan.model = render_model(plan, src)
        plan.bindings = render_bindings(src)
        if prove:
            prove_i6(tc, plan, src, schema, policies, work)
            plan.completeness = check_completeness(tc, plan, src, policies, entities, work)
    return plan


__all__: Sequence[str] = (
    "MODEL_AND_BINDINGS",
    "AttributeMapping",
    "LakehousePlan",
    "specialise",
    "tfvars_path",
    "translate",
)

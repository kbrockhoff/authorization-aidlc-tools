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
4. Rules that combine session attributes (authztools-ngl.5): when a
   tag value leaves residuals over other session attributes, the policies
   are specialised again over every combination of their values. Points
   allowed only for a combination become one conditional mapping: the
   first attribute drives its label, the others are ANDed into the same
   grant condition (`require_session_tags`, `native_grant` only). Separate
   single-label mappings would add up and over-grant.
5. I6: the mappings, re-expressed as Cedar with the module's semantics
   (`principal in Role && principal.<attribute> == <value> && labels`),
   plus binding assumptions, are proved by SymCC to imply the source.

Rules the mappings cannot express are not granted (fail closed) and are
reported: combined attributes under `attribute_role`, writes (the module
is read-only), and points a mapping cannot select, such as "only data
under regulation r".
"""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import tempfile
from collections.abc import Collection, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import yaml

from authztools.ir.policy import Rule
from authztools.toolchain import Decision, Env, ProofStatus, Toolchain
from authztools.toolchain.results import Residual, TpeResult
from authztools.translate.lakeformation.translator import (
    RESIDUAL_ATTR,
    Source,
    catalog_path,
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
from authztools.translate.lakehouse.account import LakehouseAccount, render_external, session_cond
from authztools.translate.lakehouse.config import (
    LakehouseConfig,
    LakehouseError,
    lakeformation_text,
    load_config,
)
from authztools.translate.lakehouse.reconciler import ReconcilerProof, desired_from_plan, prove_reconciler
from authztools.verify.counterexample import CounterexampleError, Minimised, Replay, minimise

MODEL_AND_BINDINGS = "lakehouse_model+bindings.cedar"  # the left-hand side of the I6 implication
ENVELOPE = "lakehouse_tenant_envelope.cedar"  # the right-hand side of the tenant-isolation implication
RECONCILER = "reconciler-proof.json"  # the reconciler's algorithm against the model (ngl.10)
ACCOUNT_MODEL = "lakehouse_account_model.cedar"  # the account state's grants (part of the model)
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
    # other session attributes ANDed into the grant condition -> allowed IdP values (ngl.5)
    require: tuple[tuple[str, tuple[str, ...]], ...] = ()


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
    envelope: str = ""  # "never cross-tenant": the tenant's (and zones') data only; empty: no tenant label
    tenant: ProofStatus | None = None  # model + bindings => envelope (ngl.7)
    tenant_failing: list[str] = field(default_factory=list[str])
    account: LakehouseAccount | None = None  # grants outside the plan, in the I6 model (ngl.9)
    external: str = ""  # their Cedar permits
    external_refuted: list[str] = field(default_factory=list[str])  # refuted without a proof
    reconciler: ReconcilerProof | None = None  # its grant algorithm over the label lattice (ngl.10)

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
        zkey = c.isolation.get("zone")
        d["eligible_principals"] = [c.lf.arn(r) for r in m.roles]
        d["method"] = c.method
        regulations: list[str] = []
        for key, vals in m.statics:
            label = c.label_of(key)
            if label == "tenant":  # implied: every mapping belongs to the tenant
                continue
            if key == zkey:
                if c.zones is not None or set(vals) != set(tag_of(c.lf, key).values):
                    d["zones"] = list(vals)
            elif label == "sensitivity":
                d["sensitivity_values"] = list(vals)
            elif label == "domain":
                if set(vals) != set(tag_of(c.lf, key).values):
                    d["domains"] = list(vals)
            elif "true" in vals:  # regulation:<r>: data labelled yes is readable
                regulations.append(label.split(":", 1)[1])
        if m.label != "sensitivity" and "sensitivity_values" not in d and "sensitivity" in c.labels:
            # every value: the module requires the dimension unless sensitivity is driven (Rule 8)
            d["sensitivity_values"] = list(tag_of(c.lf, c.labels["sensitivity"]).values)
        d["regulations"] = sorted(regulations)
        if m.require:  # one condition over several tags (native_grant); needs the module amendment
            d["require_session_tags"] = {c.session[a].key: list(tvs) for a, tvs in m.require}
        d["trusted_tag_sources"] = sorted({st.source, *(c.session[a].source for a, _ in m.require)})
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
            "account_state": None
            if self.account is None
            else {"grants": len(self.account.grants(c)), "refuted": self.external_refuted},
            "reconciler": None if self.reconciler is None else self.reconciler.to_json(),
            "tenant_isolation": None
            if self.tenant is None
            else {"status": self.tenant.value, "failing": self.tenant_failing},
        }

    def trust_base(self) -> list[dict[str, str]]:
        c = self.config
        enc = "; ".join(
            f"{st.key} -> {st.attribute} ({', '.join(f'{tv}={st.literal(tv)}' for tv in st.values)})"
            for st in c.session.values()
        )
        outside = (
            "no other grant reaches the tenant's data: static personas, other mappings and hand-made "
            "grants are outside the proof (no account state)"
            if self.account is None
            else "the account state lists every grant on the tenant's data besides the plan's mappings and "
            "the reconciler's marked grants (static personas, row filters, other mappings); writes are "
            "not proved; `authztools lakehouse drift` checks the account against it"
        )
        return [
            {
                "kind": "platform-model",
                "text": MODULE_MODEL
                + (NATIVE_MODEL.format(tenant=c.tenant) if c.method == "native_grant" else ""),
            },
            {"kind": "platform-model", "text": outside},
            {
                "kind": "data-binding",
                "text": "the catalog resources carry exactly the snapshot's labels; each IAM session is "
                f"exactly one {c.lf.role_type}; users' attributes are not pinned (every value)",
            },
            {"kind": "data-binding", "text": f"session tag values encode Cedar attributes as listed: {enc}"},
            {"kind": "data-binding", "text": session_tag_assumption(c.lf)},
        ]

    def deployable(self) -> bool:
        """Every output proof gate passed: I6, tenant isolation and the reconciler proof."""
        return proof_gates(self.to_json()) == []

    def write(self, out: Path) -> None:
        out.mkdir(parents=True, exist_ok=True)
        (out / "lakehouse-plan.json").write_text(json.dumps(self.to_json(), indent=2) + "\n")
        (out / "lakehouse_model.cedar").write_text(self.model)
        if self.account is not None:
            (out / ACCOUNT_MODEL).write_text(self.external)
        (out / "lakehouse_bindings.cedar").write_text(self.bindings)
        (out / MODEL_AND_BINDINGS).write_text(self.model + "\n" + self.bindings)
        if self.envelope:
            (out / ENVELOPE).write_text(self.envelope)
        f = out / tfvars_path(self.config.tenant)
        f.unlink(missing_ok=True)  # never leave stale deployable output behind
        if self.reconciler is not None:
            (out / RECONCILER).write_text(json.dumps(self.reconciler.to_json(), indent=2) + "\n")
        if not self.deployable():
            if f.parent.is_dir() and not any(f.parent.iterdir()):
                f.parent.rmdir()
            return
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps(self.tfvars(), indent=2) + "\n")


def proof_gates(plan: Mapping[str, Any]) -> list[str]:
    """Why a lakehouse-plan.json may not be deployed: the proofs that did not pass."""
    out: list[str] = []
    i6 = cast("dict[str, Any] | None", plan.get("I6"))
    if i6 is None or i6.get("status") != ProofStatus.PROVED.value:
        out.append(f"I6 is {'not run' if i6 is None else i6.get('status')}")
    for key, what in (("tenant_isolation", "tenant isolation"), ("reconciler", "the reconciler proof")):
        r = cast("dict[str, Any] | None", plan.get(key))
        if r is not None and r.get("status") != ProofStatus.PROVED.value:
            out.append(f"{what} is {r.get('status')}")
    return out


NATIVE_MODEL = (
    "; under native_grant the reconciler grants to IAMPrincipals with the tenant's eligibility tag "
    "(lakehouse:abac-eligible:{tenant}=true), so every native mapping reaches every eligible principal of "
    "every native mapping of the tenant; exactly those principals carry the tag, as a role tag that no "
    "session can set"
)
MODULE_MODEL = (
    "terraform-aws-lakehouse 004 semantics: a mapping lets a session of an eligible principal whose tag "
    "carries a listed value SELECT and DESCRIBE the tenant's tables and columns in the mapping zones "
    "whose driven label is one of the value's translations and whose other labels are within the "
    "static dimensions (data labelled yes for a regulation only if the regulation is listed); a mapping's "
    "require_session_tags are ANDed into the same grant condition (each tag present with a listed "
    "value); column labels are honoured as for a static reader; a session without the tag, or with an "
    "unlisted value, gets nothing; every grant carries the tenant term"
)


# --------------------------------------------------------------------------- specialisation


def specialise(est: dict[str, Any], attribute: str, value: object) -> dict[str, Any]:
    """The policy set with `principal.<attribute>` replaced by `value` (`has` by true)."""

    lit = (
        {"Set": [{"Value": x} for x in cast("list[object]", value)]}
        if isinstance(value, list)
        else {"Value": value}
    )

    def sub(n: object) -> object:
        if isinstance(n, dict):
            d = cast("dict[str, Any]", n)
            if len(d) == 1:
                for op, rep in ((".", lit), ("has", {"Value": True})):
                    e = _o(d.get(op))
                    if e.get("left") == {"Var": "principal"} and e.get("attr") == attribute:
                        return rep
            return {k: sub(v) for k, v in d.items()}
        if isinstance(n, list):
            return [sub(x) for x in cast("list[object]", n)]
        return n

    return fold(cast("dict[str, Any]", sub(est)))


_CMP = ("==", "!=", "<", "<=", ">", ">=")


def _lit(n: object) -> tuple[bool, object]:
    d = _o(n)
    if "Value" in d and len(d) == 1:
        return True, d["Value"]
    if "Set" in d and len(d) == 1:
        items = [_lit(x) for x in cast("list[object]", d["Set"])]
        if all(ok for ok, _ in items):
            return True, [v for _, v in items]
    return False, None


def _is(n: object, value: bool) -> bool:
    ok, v = _lit(n)
    return ok and v is value


def _int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _canon(v: object) -> object:
    """A hashable form of a literal with Cedar equality: sets ignore order and
    duplicates, and booleans stay distinct from integers."""
    if isinstance(v, list):
        return ("set", frozenset(_canon(x) for x in cast("list[object]", v)))
    if isinstance(v, dict):
        return ("rec", json.dumps(v, sort_keys=True))
    return (type(v).__name__, v)


def _same(a: object, b: object) -> bool:
    return _canon(a) == _canon(b)


def _eval(n: object) -> object:
    """Exact Cedar identities only: literal comparisons and membership, `!` of a
    literal, and short-circuit `&&` / `||` with a literal operand."""
    if isinstance(n, list):
        return [_eval(x) for x in cast("list[object]", n)]
    if not isinstance(n, dict):
        return n
    d = {k: _eval(v) for k, v in cast("dict[str, Any]", n).items()}
    if len(d) != 1:
        return d
    op, arg = next(iter(d.items()))
    e = _o(arg)
    lk, lv = _lit(e.get("left"))
    rk, rv = _lit(e.get("right"))
    if op in _CMP and lk and rk:
        if op == "==":
            return {"Value": _same(lv, rv)}
        if op == "!=":
            return {"Value": not _same(lv, rv)}
        if _int(lv) and _int(rv):
            a, b = cast("int", lv), cast("int", rv)
            return {"Value": {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]}
    if op == "contains" and lk and rk and isinstance(lv, list):
        return {"Value": any(_same(x, rv) for x in cast("list[object]", lv))}
    if op == "!":
        ak, av = _lit(e.get("arg"))
        if ak and isinstance(av, bool):
            return {"Value": not av}
    if op == "&&":
        if lk and lv is False:
            return {"Value": False}
        if lk and lv is True:
            return e["right"]
        if rk and rv is True:
            return e["left"]
    if op == "||":
        if lk and lv is True:
            return {"Value": True}
        if lk and lv is False:
            return e["right"]
        if rk and rv is False:
            return e["left"]
    return d


def _conjuncts(n: object) -> list[object]:
    e = _o(_o(n).get("&&"))
    return _conjuncts(e["left"]) + _conjuncts(e["right"]) if e else [n]


def fold(est: dict[str, Any], prune: bool = True) -> dict[str, Any]:
    """Constant-fold every policy condition. A top-level `when` conjunct that is
    false makes the policy inapplicable (false or error: it does not apply). With
    `prune`, a policy that can never apply is dropped (fewer distinct policy files)."""
    out = dict(est)
    pols: dict[str, Any] = {}
    for pid, raw in _o(est.get("staticPolicies")).items():
        pol = dict(_o(raw))
        conds: list[object] = []
        for c in cast("list[object]", pol.get("conditions") or []):
            cd = dict(_o(c))
            body = _eval(cd.get("body"))
            if cd.get("kind") == "when" and any(_is(x, False) for x in _conjuncts(body)):
                body = {"Value": False}
            cd["body"] = body
            conds.append(cd)
        pol["conditions"] = conds
        dead = any(
            _is(_o(c).get("body"), _o(c).get("kind", "when") != "when") for c in conds
        )  # `when` false or `unless` true
        if not (prune and dead):  # a policy whose `when` is false (or `unless` true) never applies
            pols[str(pid)] = pol
    out["staticPolicies"] = pols
    return out


# --------------------------------------------------------------------------- compile


@dataclass
class _Lattice:
    keys: list[str]  # table-level keys (database and table tags)
    col_keys: list[str]
    points: list[tuple[Point, str]]  # table point -> synthetic table id
    columns: dict[str, list[tuple[Point, str]]]  # synthetic table -> (column point, column id)
    entities: list[dict[str, Any]]
    rows: dict[str, str] = field(default_factory=dict[str, str])  # synthetic table -> its unknown row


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
            if "row" in lv:  # a table grant reads every row: any row of the table, attributes unknown
                out.append((role, a, cfg.types["row"], lat.rows[tb]))
    return out


def _path_est(path: str) -> dict[str, Any]:
    parts = path.split(".")
    e: dict[str, Any] = {"Var": parts[0]}
    for part in parts[1:]:
        e = {".": {"left": e, "attr": part}}
    return e


def specialise_resource(
    est: dict[str, Any], src: Source, level: str, keys: Sequence[str], point: Point
) -> dict[str, Any]:
    """The policy set for a resource at `level` whose labels are `point`: reads
    of label attributes along the catalog path become the point's values (for
    an unknown row, every other row and table attribute stays unknown). Then
    constant-folded, so `unknown && false` does not keep a policy live."""
    cfg = src.cfg
    dots: dict[tuple[str, str], object] = {}
    has: dict[tuple[str, str], bool] = {}
    for k, tv in zip(keys, point, strict=True):
        tag = tag_of(cfg, k)
        path = catalog_path(cfg, level, tag.level)
        if path is None:
            continue
        left = json.dumps(_path_est(path), sort_keys=True)
        if tag.kind == "has":
            has[(left, tag.attribute)] = tv == "true"
        else:
            dots[(left, tag.attribute)] = tag.json[tv]
            has[(left, tag.attribute)] = True

    def sub(n: object) -> object:
        if isinstance(n, dict):
            d = cast("dict[str, Any]", n)
            if len(d) == 1:
                for op, table in ((".", dots), ("has", has)):
                    e = _o(d.get(op))
                    key = (json.dumps(e.get("left"), sort_keys=True), str(e.get("attr")))
                    if e and key in table:
                        return {"Value": table[key]}
            return {k: sub(v) for k, v in d.items()}
        if isinstance(n, list):
            return [sub(x) for x in cast("list[object]", n)]
        return n

    return fold(cast("dict[str, Any]", sub(est)))


Assign = tuple[tuple[str, str], ...]  # (attribute, IdP tag value) pairs; the first drives the label
TPE_WORKERS = min(8, os.cpu_count() or 1)  # concurrent `cedar tpe` processes
MAX_COMBINATIONS = 64  # value combinations tried for one rule that combines session attributes


@dataclass
class _Decided:
    allowed: dict[tuple[str, Assign], set[Point]]  # (role, assignment) -> points
    why: dict[tuple[str, Assign], set[str]]
    gaps: list[str]
    row_rules: set[str] = field(default_factory=set[str])
    # a combination's points before subtracting smaller combinations' (for packing)
    raw: dict[tuple[str, Assign], set[Point]] = field(default_factory=dict[tuple[str, Assign], set[Point]])


def _points_for(
    src: Source, lat: _Lattice, dec: dict[Req, Decision], role: str, defaults: Point
) -> tuple[set[Point], list[str], set[Point]]:
    """Points allowed for every mapped action (the module grants them together), gap
    notes, and the points allowed for some mapped actions only."""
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
            if "row" in lv and dec[(role, a, cfg.types["row"], lat.rows[tb])] is not Decision.ALLOW:
                partial.append(
                    f"{a} {dict(zip(lat.keys, pv, strict=True))}: some rows are restricted; a mapping has no "
                    "row filter (lakehouse D6, sandbox S8)"
                )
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
    return both, partial, union - both


@dataclass
class _RoleDecision:
    points: set[Point]
    notes: list[str]
    some_actions: set[Point]  # allowed for some mapped actions only
    depends: set[str]
    row_rules: set[str] = field(default_factory=set[str])  # rules that keep some rows from a table read
    dec: dict[Req, Decision] = field(default_factory=dict[Req, Decision])  # every decided request


@dataclass
class _Ctx:
    tc: Toolchain
    src: Source
    lh: LakehouseConfig
    lat: _Lattice
    schema: Path
    entities: Path
    est: dict[str, Any]
    defaults: Point
    workdir: Path
    n: int = 0
    role_sensitive: bool = True  # some policy names a role entity
    seen: dict[str, set[str]] = field(default_factory=dict[str, set[str]])  # gap notes reported, per role
    tpe_cache: dict[tuple[str, Req], TpeResult] = field(default_factory=dict[tuple[str, Req], TpeResult])

    def who(self, role: str, assign: Assign) -> str:
        tags = " ".join(f"{self.lh.session[a].key}={tv!r}" for a, tv in assign)
        return f"{self.src.cfg.role_type}::{json.dumps(role)} {tags}"

    def decide(
        self, assign: Assign, parents: dict[str, _RoleDecision] | None = None
    ) -> dict[str, _RoleDecision]:
        """Per role: points allowed for every value of the unassigned attributes, gap notes,
        points allowed for some mapped actions only, and the attributes residuals still read.

        With `parents` (the decision for a sub-assignment), only the requests it left
        unknown are decided again: allowed for every value stays allowed for each value."""
        est = self.est
        for a, tv in assign:
            est = specialise(est, a, self.lh.session[a].values[tv])
        self.n += 1
        cfg = self.src.cfg
        files: dict[tuple[str, str], Path] = {}

        def file(rtype: str, rid: str) -> Path:
            if (rtype, rid) not in files:
                files[(rtype, rid)] = _policy_file(self, est, rtype, rid)
            return files[(rtype, rid)]

        # without a policy that names a role, every role decides alike: decide one, share it
        roles = self.src.principals if self.role_sensitive else self.src.principals[:1]
        ttype = cfg.types["table"]

        def known(r: Req) -> Decision | None:
            d = parents[r[0]].dec.get(r) if parents is not None else None
            return d if d in (Decision.ALLOW, Decision.DENY) else None

        def run(r: Req) -> TpeResult:
            f = file(r[2], r[3])
            key = (f.name, r)
            if key in self.tpe_cache:
                return self.tpe_cache[key]
            self.tpe_cache[key] = res = self.tc.cedar.tpe(
                self.schema, f, self.entities, cfg.principal_type, uid("Action", r[1]), r[2],
                principal_eid=member_id(r[0]), resource_eid=r[3], policy_format="json",
            )  # fmt: skip
            return res

        reqs = [r for role in roles for r in _requests(self.src, self.lat, role)]
        table_of = {col: tb for tb, cols in self.lat.columns.items() for _, col in cols}
        table_of |= {row: tb for tb, row in self.lat.rows.items()}
        dec: dict[str, dict[Req, Decision]] = {
            role: dict(parents[role].dec) if parents is not None else {} for role in roles
        }
        results: dict[Req, TpeResult] = {}
        with ThreadPoolExecutor(max_workers=TPE_WORKERS) as pool:
            # tables first: a column or row decision matters only below an allowed table
            tables = [r for r in reqs if r[2] == ttype and known(r) is None]
            results |= dict(zip(tables, pool.map(run, tables), strict=True))
            for r, res in results.items():
                dec[r[0]][r] = res.decision
            below = [
                r for r in reqs
                if r[2] != ttype and known(r) is None
                and dec[r[0]].get((r[0], r[1], ttype, table_of[r[3]])) is Decision.ALLOW
            ]  # fmt: skip
            more = dict(zip(below, pool.map(run, below), strict=True))
        results |= more
        out: dict[str, _RoleDecision] = {}
        for role in roles:
            depends: set[str] = set()
            row_rules: set[str] = set()
            for r, res in results.items():
                if r[0] != role:
                    continue
                if res.decision is Decision.ERROR:
                    msg = "; ".join(x for d in res.diagnostics for x in d.flatten())
                    raise LakehouseError(f"cedar tpe failed for {r} with {dict(assign)}: {msg}")
                if r[2] == cfg.types["row"] and res.decision is not Decision.ALLOW:
                    row_rules |= {_rule_id(x) for x in res.live_residuals() if x.effect == "forbid"}
                dec[role][r] = res.decision
                if res.decision is Decision.UNKNOWN:
                    depends |= {a for x in res.live_residuals() for a in RESIDUAL_ATTR.findall(x.condition)}
            pts, notes, some = _points_for(self.src, self.lat, dec[role], role, self.defaults)
            out[role] = _RoleDecision(
                pts, notes, some, depends - {a for a, _ in assign}, row_rules, dec[role]
            )
        for role in self.src.principals:
            if role not in out:  # role-insensitive: the same decision (points carry no role)
                out[role] = out[roles[0]]
        return out


def _policy_file(ctx: _Ctx, est: dict[str, Any], rtype: str, rid: str) -> Path:
    """The policy set specialised to one lattice resource's labels (content-addressed)."""
    src, lat, cfg = ctx.src, ctx.lat, ctx.src.cfg
    if rtype == cfg.types["table"]:
        pv = next(pv for pv, tb in lat.points if tb == rid)
        policies = specialise_resource(est, src, "table", lat.keys, pv)
    elif rtype == cfg.types["row"]:
        tb = next(tb for tb, row in lat.rows.items() if row == rid)
        pv = next(pv for pv, t in lat.points if t == tb)
        policies = specialise_resource(est, src, "row", lat.keys, pv)
    else:
        tb, cv = next((tb, cv) for tb, cols in lat.columns.items() for cv, col in cols if col == rid)
        pv = next(pv for pv, t in lat.points if t == tb)
        policies = specialise_resource(est, src, "column", lat.keys + lat.col_keys, pv + cv)
    text = json.dumps(policies, sort_keys=True)  # equal policy sets share results
    f = ctx.workdir / f"lakehouse_policies_{hashlib.sha256(text.encode()).hexdigest()[:24]}.json"
    if not f.exists():  # publish complete files only: other workers may share this name
        fd, tmp = tempfile.mkstemp(dir=ctx.workdir, prefix=f.stem, suffix=".tmp")
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        Path(tmp).replace(f)
    return f


def _rule_id(r: Residual) -> str:
    return dict(r.annotations).get("id", r.policy_id)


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
    est = tc.cedar.translate_policy(policies)
    ctx = _Ctx(tc, src, lh, lat, schema, tf, est, defaults, workdir)
    ctx.role_sensitive = json.dumps({"type": role_t})[1:-1] in json.dumps(est)
    out = _Decided({}, {}, [])
    pending: list[tuple[str, str, str, set[str]]] = []
    some: dict[tuple[str, Assign], set[Point]] = {}
    singles: dict[tuple[str, str], dict[str, _RoleDecision]] = {}
    for attr, st in sorted(lh.session.items()):
        if st.drives is None:  # condition only: reached through the combination pass
            continue
        for tv in st.values:
            singles[(attr, tv)] = ctx.decide(((attr, tv),))
            for role, rd in singles[(attr, tv)].items():
                key = (role, ((attr, tv),))
                out.allowed[key], some[key] = rd.points, rd.some_actions
                out.row_rules |= rd.row_rules
                out.gaps += _partial(
                    ctx.who(role, key[1]), rd.notes, rd.some_actions, ctx.seen.setdefault(role, set())
                )
                if rd.depends:
                    pending.append((role, attr, tv, rd.depends))
    out.gaps += _combine(ctx, out, some, pending, singles)
    out.why = _why(tc, src, lh, lat, policies, out.allowed, workdir)
    return out


def _ordered(pairs: set[tuple[str, str]], lh: LakehouseConfig) -> Assign:
    """Driver first: the first attribute (by name) that drives a label; then the rest by name."""
    srt = sorted(pairs)
    driver = next(p for p in srt if lh.session[p[0]].drives is not None)
    return (driver, *(p for p in srt if p != driver))


def _partial(who: str, notes: list[str], some: set[Point], seen: set[str]) -> list[str]:
    """Gap lines for notes not yet reported for the role (a combination repeats its parts')."""
    new = [n for n in notes if n not in seen]
    seen.update(new)
    if some:
        new.append(f"{len(some)} point(s) allowed for some mapped actions only")
    return [f"{who}: {p}; not granted (a mapping grants read and describe together)" for p in new]


def _combine(
    ctx: _Ctx, out: _Decided, some: dict[tuple[str, Assign], set[Point]],
    pending: list[tuple[str, str, str, set[str]]], singles: dict[tuple[str, str], dict[str, _RoleDecision]],
) -> list[str]:  # fmt: skip
    """Second pass (ngl.5): a tag value whose residuals read other session attributes
    is refined one attribute at a time, only where points are still unknown. Points
    allowed only for a combination are conditional on what it adds."""
    lh = ctx.lh
    gaps: list[str] = []
    nodes: dict[frozenset[tuple[str, str]], dict[str, _RoleDecision]] = {}
    roots: dict[tuple[str, str], set[str]] = {}
    for role, attr, tv, reads in pending:
        who = ctx.who(role, ((attr, tv),))
        if undeclared := reads - set(lh.session):  # those points stay unknown (not granted)
            gaps.append(
                f"{who}: some points also depend on {', '.join(sorted(undeclared))}, not a declared "
                "session tag; not granted"
            )
        if not reads & set(lh.session):
            continue
        if lh.method != "native_grant":
            gaps.append(
                f"{who}: some points also depend on {', '.join(sorted(reads & set(lh.session)))}; "
                "combining session attributes needs method native_grant (an attribute role carries one "
                "label value); not granted"
            )
            continue
        roots.setdefault((attr, tv), set()).add(role)
    for (attr, tv), _roles in sorted(roots.items()):
        stack = [(frozenset({(attr, tv)}), singles[(attr, tv)])]
        count = 0
        while stack:
            key, parents = stack.pop()
            reads = set[str]().union(*(rd.depends for rd in parents.values())) & set(lh.session)
            nxt = sorted(reads - {a for a, _ in key})
            if not nxt:
                continue
            a = nxt[0]  # refine one attribute at a time
            for v in lh.session[a].values:
                k2 = key | {(a, v)}
                count += 1
                if count > MAX_COMBINATIONS:
                    gaps.append(
                        f"{ctx.who(sorted(_roles)[0], ((attr, tv),))}: more than {MAX_COMBINATIONS} "
                        "combinations of session attributes; the rest is not granted"
                    )
                    stack.clear()
                    break
                if k2 not in nodes:
                    nodes[k2] = ctx.decide(_ordered(set(k2), lh), parents)
                stack.append((k2, nodes[k2]))
    # every sub-combination with a driving attribute too, so a combination is conditioned
    # only on what it adds (public regional data needs Regions=All, not also a Domains value)
    subs = {
        frozenset(sub)
        for key in nodes
        for n in range(2, len(key))
        for sub in itertools.combinations(sorted(key), n)
        if any(lh.session[a].drives is not None for a, _ in sub)
    }
    for sub in sorted(subs - set(nodes), key=lambda k: (len(k), sorted(k))):
        below = [k for k in nodes if k < sub]  # the largest decided part, else a single
        driver = next((a, v) for a, v in sorted(sub) if lh.session[a].drives is not None)
        parents = nodes[max(below, key=len)] if below else singles[driver]
        nodes[sub] = ctx.decide(_ordered(set(sub), lh), parents)
    for key in sorted(nodes, key=lambda k: (len(k), sorted(k))):
        assign = _ordered(set(key), lh)
        for role, rd in nodes[key].items():
            granted: set[Point] = set()
            known: set[Point] = set()  # already reported for a smaller combination
            for n in range(1, len(key)):
                for sub in itertools.combinations(sorted(key), n):
                    if n == 1:
                        granted |= out.allowed.get((role, sub), set())
                        known |= some.get((role, sub), set())
                    elif frozenset(sub) in nodes:
                        granted |= nodes[frozenset(sub)][role].points
                        known |= nodes[frozenset(sub)][role].some_actions
            out.allowed[(role, assign)] = rd.points - granted
            out.raw[(role, assign)] = rd.points
            out.row_rules |= rd.row_rules
            gaps += _partial(
                ctx.who(role, assign), rd.notes, rd.some_actions - known, ctx.seen.setdefault(role, set())
            )
    return gaps


def _why(
    tc: Toolchain, src: Source, lh: LakehouseConfig, lat: _Lattice, policies: Path,
    allowed: dict[tuple[str, Assign], set[Point]], workdir: Path,
) -> dict[tuple[str, Assign], set[str]]:  # fmt: skip
    """Traceability: rules that allow the granted table points for members with
    the tag value and two contrasting samples of every other attribute."""
    cfg = src.cfg
    pt, role_t = cfg.principal_type, str(cfg.role_type)
    shape = _o(_o(_o(_o(src.schema[""]["entityTypes"]).get(pt)).get("shape")).get("attributes"))
    tables = {pv: tb for pv, tb in lat.points}
    nk = len(lat.keys)
    out: dict[tuple[str, Assign], set[str]] = {}
    for key, pts in allowed.items():
        role, assign = key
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
            attrs = sample_attrs(shape, src, hi) | {a: lh.session[a].values[tv] for a, tv in assign}
            ef = workdir / "lakehouse_member_entities.json"
            ent = {
                "uid": {"type": pt, "id": member_id(role)},
                "attrs": attrs,
                "parents": [{"type": role_t, "id": role}],
            }
            known = [e for e in lat.entities if e.get("attrs") is not None]  # not the unknown rows
            ef.write_text(json.dumps([*src.entities, *known, ent]))
            res = tc.cedar.authorize_batch(policies, ef, batch)
            found.append([set(r.determining_policies) for r in res])
        rules: set[str] = set()
        for lo, hi_ in zip(*found, strict=True):
            rules |= lo & hi_ or lo | hi_
        out[key] = rules
    return out


Statics = tuple[tuple[str, tuple[str, ...]], ...]
GKey = tuple[str, Statics, Assign]  # driver attribute, statics, required (attribute, value)s
MKey = tuple[str, Statics, tuple[str, ...], Any, tuple[str, ...]]  # ..., required attributes, content, roles


def _mappings(
    src: Source, lh: LakehouseConfig, lat: _Lattice, d: _Decided
) -> tuple[list[AttributeMapping], list[str]]:
    cfg = src.cfg
    all_keys = lat.keys + lat.col_keys
    order = {k: tag_of(cfg, k).values for k in all_keys}
    regs = set(lh.regulations.values())
    reg_idx = {i for i, k in enumerate(all_keys) if k in regs}
    gaps: list[str] = []
    # (driver attribute, statics, required (attribute, value)s) -> role -> tag value -> driven values
    groups: dict[GKey, dict[str, dict[str, set[str]]]] = {}
    rules: dict[GKey, set[str]] = {}
    scope = _scope(lh, all_keys)
    for (role, assign), allowed in sorted(d.allowed.items()):
        (attr, tv), req = assign[0], assign[1:]

        def inside(pts: set[Point]) -> set[Point]:  # the tenant's own data, in its zones
            return {p for p in pts if all(p[i] in ok for i, ok in scope)}

        pts = inside(allowed)
        dkey = lh.labels[str(lh.session[attr].drives)]
        if req:  # with the unregulated twins smaller combinations already reach: a mapping
            # cannot select "only data under regulation r", but can list r (both kinds readable)
            free = {tuple(x for i, x in enumerate(q) if i not in reg_idx) for q in pts}
            pts |= {
                q
                for q in inside(d.raw[(role, assign)])
                if tuple(x for i, x in enumerate(q) if i not in reg_idx) in free
            }
        for box in pack(pts, all_keys):
            if any(box[k] == ["true"] for k in regs):  # "only data under regulation r": not selectable
                tags = " ".join(f"{a}={v!r}" for a, v in assign)
                gaps.append(
                    f"{cfg.role_type}::{json.dumps(role)} {tags} {box}: allowed only on data labelled "
                    "yes for a regulation; a mapping cannot select that, not granted"
                )
                continue
            statics = tuple((k, tuple(v for v in order[k] if v in box[k])) for k in all_keys if k != dkey)
            g = groups.setdefault((attr, statics, req), {}).setdefault(role, {})
            g.setdefault(tv, set()).update(box[dkey])
            rules.setdefault((attr, statics, req), set()).update(d.why.get((role, assign), set()))
    # same content for several roles -> one mapping; then, for one required attribute,
    # same content and roles for several of its values -> one mapping listing them
    merged: dict[MKey, tuple[set[tuple[str, ...]], set[str]]] = {}
    by_role: dict[tuple[str, Statics, Assign, Any], set[str]] = {}
    for (attr, statics, req), per_role in groups.items():
        dkey = lh.labels[str(lh.session[attr].drives)]
        for role, vals in per_role.items():
            content = tuple((tv, tuple(v for v in order[dkey] if v in vals[tv])) for tv in sorted(vals))
            by_role.setdefault((attr, statics, req, content), set()).add(role)
    for (attr, statics, req, content), roles in by_role.items():
        rkey = tuple(a for a, _ in req)
        e = merged.setdefault((attr, statics, rkey, content, tuple(sorted(roles))), (set(), set()))
        e[0].add(tuple(v for _, v in req))
        e[1].update(rules[(attr, statics, req)])
    out: list[AttributeMapping] = []
    for n, ((attr, statics, rkey, content, roles), (rvals, why)) in enumerate(
        sorted(merged.items(), key=lambda x: json.dumps(x[0])), 1
    ):
        require: tuple[tuple[str, tuple[str, ...]], ...] = ()
        if len(rkey) == 1:
            require = ((rkey[0], tuple(sorted(v[0] for v in rvals))),)
        elif rkey:  # several required attributes: one mapping per value combination
            for k, combo in enumerate(sorted(rvals)):
                out.append(_mapping(lh, f"{n}_{k}", attr, content, statics, roles, why,
                                    tuple((a, (v,)) for a, v in zip(rkey, combo, strict=True))))  # fmt: skip
            continue
        out.append(_mapping(lh, str(n), attr, content, statics, roles, why, require))
    return out, gaps


def _scope(lh: LakehouseConfig, keys: Sequence[str]) -> list[tuple[int, set[str]]]:
    """Point positions of the isolation labels, and the values this tenant's mappings may grant."""
    out: list[tuple[int, set[str]]] = []
    iso = lh.isolation
    if "tenant" in iso:
        out.append((keys.index(iso["tenant"]), {lh.tenant}))
    if "zone" in iso and lh.zones is not None:
        out.append((keys.index(iso["zone"]), set(lh.zones)))
    return out


def _mapping(
    lh: LakehouseConfig, n: str, attr: str, content: Any, statics: Statics, roles: tuple[str, ...],
    why: set[str], require: tuple[tuple[str, tuple[str, ...]], ...],
) -> AttributeMapping:  # fmt: skip
    suffix = "".join(f"_and_{a}" for a, _ in require)
    return AttributeMapping(
        name=f"authztools_{attr}{suffix}_{n}",
        attribute=attr,
        label=str(lh.session[attr].drives),
        values=content,
        statics=statics,
        roles=roles,
        source_rules=tuple(sorted(why)),
        require=require,
    )


# --------------------------------------------------------------------------- module semantics (Cedar)


def render_model(plan: LakehousePlan, src: Source) -> str:
    lh, cfg = plan.config, src.cfg
    out = ["// GENERATED: lakehouse attribute mappings as Cedar (trust base: lakehouse module model)"]
    # native_grant: every mapping reaches every eligible principal of the tenant (one eligibility tag)
    native = _eligible_arns(plan)
    tenant_wide = None if native is None else [r for r in src.principals if cfg.arn(r) in set(native)]
    for m in plan.mappings:
        st = lh.session[m.attribute]
        dkey = lh.labels[m.label]
        for role in m.roles if tenant_wide is None else tenant_wide:
            for i, (tv, dvals) in enumerate(m.values):
                labels = [(dkey, dvals), *m.statics]
                for a in cfg.permissions:
                    for lv in sorted(src.applies(a)):
                        conds = [session_cond(st, [tv])]
                        conds += [session_cond(lh.session[ra], tvs) for ra, tvs in m.require]
                        conds += [tag_cond(cfg, tag_of(cfg, k), lv, vals) for k, vals in labels]
                        pol = permit(
                            f"lakehouse.{m.name}.{role}.{i}.{a}.{lv}",
                            cfg.scope(role),
                            a,
                            cfg.types[lv],
                            conds,
                        )
                        if pol:
                            req = "".join(f" && {lh.session[a].key} in {list(v)}" for a, v in m.require)
                            out.append(f"// {st.key}={json.dumps(tv)}{req}\n{pol}")
    return "\n\n".join(out) + "\n"


def render_envelope(lh: LakehouseConfig, src: Source) -> str:
    """The "never cross-tenant" invariant: any data action, on the tenant's own
    data in its zones only (empty without a `tenant` label)."""
    if "tenant" not in lh.isolation:
        return ""
    cfg = src.cfg
    allowed = [(lh.isolation["tenant"], [lh.tenant])]
    if "zone" in lh.isolation and lh.zones is not None:
        allowed.append((lh.isolation["zone"], list(lh.zones)))
    out = [f"// GENERATED: never cross-tenant: {dict(allowed)}"]
    for a in cfg.permissions:
        for lv in sorted(src.applies(a)):
            conds = [tag_cond(cfg, tag_of(cfg, k), lv, vals) for k, vals in allowed]
            pol = permit(f"tenant.{a}.{lv}", "principal", a, cfg.types[lv], conds)
            if pol:
                out.append(pol)
    return "\n\n".join(out) + "\n"


def prove_tenant(tc: Toolchain, plan: LakehousePlan, src: Source, schema: Path, workdir: Path) -> None:
    """SymCC: lakehouse model + bindings => the tenant envelope, for every environment."""
    if not plan.envelope:
        return
    lhs, rhs = workdir / MODEL_AND_BINDINGS, workdir / ENVELOPE
    lhs.write_text(plan.model + "\n" + plan.bindings)
    rhs.write_text(plan.envelope)
    statuses: set[ProofStatus] = set()
    for env in i6_envs(src):
        r = tc.cedar.implies(env, schema, lhs, rhs)
        statuses.add(r.status)
        if r.status is not ProofStatus.PROVED:
            cx = r.counterexample
            detail = f": {cx.principal} {cx.action} {cx.resource}" if cx is not None else ""
            plan.tenant_failing.append(f"{' '.join(env)} {r.status.value}{detail}")
    if not plan.tenant_failing:
        plan.tenant = ProofStatus.PROVED
    elif statuses <= {ProofStatus.PROVED, ProofStatus.REFUTED}:
        plan.tenant = ProofStatus.REFUTED
    else:
        plan.tenant = ProofStatus.ERROR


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
    plan.i6_failing += plan.external_refuted  # grants to principals the source does not know
    if plan.external_refuted:
        statuses.add(ProofStatus.REFUTED)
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
    if plan.envelope:  # another tenant's (or zone's) data is not this tenant's gap
        env = workdir / ENVELOPE
        env.write_text(plan.envelope)
        inside = decide_all(tc, env, entities, cfg, missed)
        missed = [r for r in missed if inside[r] is not None]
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


def _gates(est: dict[str, Any], lh: LakehouseConfig) -> tuple[dict[str, set[str]], set[str]]:
    """Rule id -> principal attributes it reads that no mapping can carry (lakehouse D7);
    and the rules that read a resource attribute other than the catalog link (on a
    Row: a row filter, lakehouse D6)."""
    out: dict[str, set[str]] = {}
    readers: set[str] = set()
    link = lh.lf.links["row"]
    for pid, raw in _o(est.get("staticPolicies")).items():
        pol = _o(raw)
        rid = str(_o(pol.get("annotations")).get("id") or pid)
        read: set[str] = set()
        stack: list[object] = [pol.get("conditions")]
        while stack:
            n = stack.pop()
            if isinstance(n, dict):
                d = cast("dict[str, Any]", n)
                for op in (".", "has"):
                    e = _o(d.get(op))
                    if e.get("left") == {"Var": "principal"}:
                        read.add(str(e.get("attr")))
                    if e.get("left") == {"Var": "resource"} and e.get("attr") != link:
                        readers.add(rid)
                stack.extend(d.values())
            elif isinstance(n, list):
                stack.extend(cast("list[object]", n))
        if bad := read - set(lh.session):
            out[rid] = bad
    return out, readers


def _untranslatable(rule: str, reasons: list[str], handling: str, via: str) -> dict[str, Any]:
    return {"rule": rule, "status": "untranslatable", "reasons": reasons, "handling": handling, "via": via}


def _report(
    src: Source, lh: LakehouseConfig, mappings: list[AttributeMapping], rules: list[Rule],
    row_rules: Collection[str] = (), gates: tuple[dict[str, set[str]], set[str]] | None = None,
) -> list[dict[str, Any]]:  # fmt: skip
    cfg = src.cfg
    gated, readers = gates or ({}, set[str]())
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
        closed = "folded-fail-closed" if r.effect == "forbid" else "omitted-permit"
        row_filter = r.id in row_rules and r.id in readers  # reads row attributes (P4: region)
        if data and row_filter:
            out.append(_untranslatable(r.id, ["platform-limit"], "folded-fail-closed",
                "row filter: a mapping has no row filter (lakehouse D6, sandbox S8); tables whose rows it "
                "may restrict are not granted read"))  # fmt: skip
        elif data and r.id in gated:
            attrs = ", ".join(f"principal.{a}" for a in sorted(gated[r.id]))
            out.append(_untranslatable(r.id, ["end-user-attribute"], closed,
                f"reads {attrs}, not a session tag a mapping can carry (lakehouse D7); the access it "
                "governs is not granted"))  # fmt: skip
        elif data and r.effect == "forbid":
            out.append(
                {"rule": r.id, "status": "translated", "via": "narrowing: denied points are never mapped"}
            )
        elif data and rtype == cfg.types["row"]:
            ok = bool(mappings)
            via = "rows are read through table grants" if ok else "no table grant reads these rows"
            out.append({"rule": r.id, "status": "translated" if ok else "not-granted", "via": via})
        elif data:
            ok = r.id in used
            via = "attribute mappings" if ok else "allows nothing an attribute mapping can express"
            out.append({"rule": r.id, "status": "translated" if ok else "not-granted", "via": via})
        elif other and r.effect == "forbid":
            out.append(
                {"rule": r.id, "status": "translated", "via": "absence of grants: mappings are read-only"}
            )
        elif other:
            out.append(_untranslatable(r.id, ["platform-limit"], "omitted-permit",
                f"not emitted (fail closed): mappings are read-only; actions {sorted(other)}"))  # fmt: skip
    return out


def _strs(v: object) -> list[str]:
    return [str(x) for x in cast("list[object]", v)] if isinstance(v, list) else []


# --------------------------------------------------------------------------- entry point


def _lattice_of(src: Source) -> _Lattice:
    keys, syn, points, columns = lattice(src)
    lat = _Lattice(
        keys=keys,
        col_keys=[t.key for t in src.cfg.tags_at("column")],
        points=[(p.values, p.table) for p in points],
        columns=columns,
        entities=syn,
    )
    if "row" in {lv for a in src.cfg.permissions for lv in src.applies(a)}:
        rtype = src.cfg.types["row"]
        lat.rows = {tb: f"__lakehouse__.row.{tb}" for _, tb in lat.points}
        lat.entities += [
            {"uid": {"type": rtype, "id": r}, "attrs": None, "parents": []} for r in lat.rows.values()
        ]
    return lat


def _eligible_arns(plan: LakehousePlan) -> list[str] | None:
    """Under native_grant, the tenant's eligible principals (the plan's and the account
    state's native mappings): every native mapping reaches all of them."""
    c = plan.config
    if c.method != "native_grant":
        return None
    arns = {c.lf.arn(r) for m in plan.mappings for r in m.roles}
    if plan.account is not None:
        arns |= {
            str(p)
            for m in _o(plan.account.data.get("attribute_mappings")).values()
            if _o(m).get("method", "native_grant") == "native_grant"
            for p in cast("list[object]", _o(m).get("eligible_principals") or [])
        }
    return sorted(arns)


def _tenant_wide(
    mappings: list[AttributeMapping], gaps: list[str], src: Source, account: LakehouseAccount | None
) -> tuple[list[AttributeMapping], list[str]]:
    """native_grant: one eligibility tag per tenant, so each mapping reaches every eligible
    principal of the tenant's native mappings. A mapping is kept only if the source allows it
    for all of them (fail closed: the others are reported)."""
    cfg = src.cfg
    arn_role = {cfg.arn(r): r for r in src.principals}
    everyone = {r for m in mappings for r in m.roles}
    if account is not None:
        for m in _o(account.data.get("attribute_mappings")).values():
            if _o(m).get("method", "native_grant") == "native_grant":
                everyone |= {
                    arn_role.get(str(p), str(p))
                    for p in cast("list[object]", _o(m).get("eligible_principals") or [])
                }
    kept = [m for m in mappings if set(m.roles) >= everyone]
    gaps = list(gaps)
    for m in mappings:
        if m not in kept:
            missing = ", ".join(sorted(everyone - set(m.roles)))
            gaps.append(
                f"mapping {m.name} ({', '.join(m.roles)}): native_grant reaches every eligible principal "
                f"of the tenant (one eligibility tag), and the source does not allow it for {missing}; "
                "not granted"
            )
    return kept, gaps


def translate(
    tc: Toolchain, schema: Path, policies: Path, entities: Path, config_text: str, *, prove: bool = True,
    account: LakehouseAccount | None = None,
) -> LakehousePlan:  # fmt: skip
    schema_json = tc.cedar.translate_schema(schema)
    lh = load_config(config_text, schema_json)
    src = load_source(tc, schema, policies, entities, lakeformation_text(_o(yaml.safe_load(config_text))))
    lat = _lattice_of(src)
    with tempfile.TemporaryDirectory(prefix="authztools-lakehouse-") as d:
        work = Path(d)
        decided = _decide(tc, src, lh, schema, policies, lat, work)
        mappings, gaps = _mappings(src, lh, lat, decided)
        if lh.method == "native_grant":
            mappings, gaps = _tenant_wide(mappings, gaps, src, account)
        report = _report(
            src, lh, mappings, src.rules, decided.row_rules, _gates(tc.cedar.translate_policy(policies), lh)
        )
        plan = LakehousePlan(lh, mappings, report, decided.gaps + gaps)
        plan.model = render_model(plan, src)
        if account is not None:
            if account.tenant != lh.tenant:
                raise LakehouseError(f"account state is for tenant {account.tenant!r}, not {lh.tenant!r}")
            plan.account = account
            plan.external, plan.external_refuted = render_external(account, lh, src, _eligible_arns(plan))
            plan.model += "\n" + plan.external
        plan.bindings = render_bindings(src)
        plan.envelope = render_envelope(lh, src)
        if prove:
            prove_i6(tc, plan, src, schema, policies, work)
            prove_tenant(tc, plan, src, schema, work)
            if lh.method == "native_grant" and plan.mappings:
                acct = account.data if account is not None else None
                plan.reconciler = prove_reconciler(
                    tc, lh, src, desired_from_plan(plan.to_json(), acct), plan.model,
                    (lat.keys, lat.col_keys, lat.points, lat.columns, lat.entities),
                )  # fmt: skip
            plan.completeness = check_completeness(tc, plan, src, policies, entities, work)
    return plan


__all__: Sequence[str] = (
    "ENVELOPE",
    "MODEL_AND_BINDINGS",
    "AttributeMapping",
    "LakehousePlan",
    "specialise",
    "tfvars_path",
    "translate",
)

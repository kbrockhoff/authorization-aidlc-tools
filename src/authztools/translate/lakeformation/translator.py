"""Source Cedar (data plane) -> AWS Lake Formation plan: LF-Tags,
tag-expression grants and data cells filters, with the I6 soundness proof
(authztools-hh7; ported from spikes/policy-language/cedar/targets/lakeformation).

Method: semantic compilation over the finite tag lattice.

1. The LF-Tag keys are finite resource attributes (`lakeformation.yaml`).
   For every point of the lattice there is a synthetic database, table,
   columns and rows carrying exactly those tags.
2. For every IAM role (source principal) and mapped action, `cedar
   authorize` decides every lattice point. Forbids are compiled by
   narrowing: a denied point never appears in a grant.
3. Allowed points are packed into tag expressions (AND across keys, OR
   within a key). A row-filtered table that a role may read only in part
   gets a data cells filter per (role, table); its rows are the row-filter
   values the source allows, enumerated over the attribute's finite enum.
4. I6: the plan is re-expressed as Cedar (the LF semantics model). SymCC
   proves `LF model + bindings => source` in every request environment.
   The bindings pin the attributes of the named roles and catalog
   resources to the snapshot (trust base). Completeness (source allows =>
   LF allows) is checked exhaustively over the snapshot.

An account state (IAMAllowedPrincipals left on, S3 access that bypasses
LF; hole classes 8a.1 and 8a.3) joins the model as extra permits, so the
proof covers the account as deployed, not only the plan.

User-in-role principals (`role_type`, authztools-ngl.2): grants go to
roles, and the users who assume a role carry session-tag attributes the
snapshot does not fix. Step 2 then asks Cedar's type-aware partial
evaluation (TPE) about a member of the role whose attributes are
unknown: a point is granted only if TPE allows it for every attribute
value. A point that depends on the attributes is not granted (fail
closed) and is reported. The bindings pin no user attributes, so I6
holds for every session-tag value.
"""

from __future__ import annotations

import itertools
import json
import re
import tempfile
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import yaml

from authztools.ir.policy import Rule, read_policies
from authztools.toolchain import Decision, Env, ProofStatus, Toolchain
from authztools.translate.lakeformation.config import Config, LakeFormationError, Tag, load_config
from authztools.verify.counterexample import CounterexampleError, Minimised, Replay, minimise

SYN = "__lf__"
MODEL_AND_BINDINGS = "lf_model+bindings.cedar"  # the left-hand side of the I6 implication


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def _strs(v: object) -> list[str]:
    return [str(x) for x in cast("list[object]", v)] if isinstance(v, list) else []


def ref(t: str, i: str) -> dict[str, Any]:
    return {"__entity": {"type": t, "id": i}}


def uid(t: str, i: str) -> str:
    return f"{t}::{json.dumps(i)}"


# --------------------------------------------------------------------------- account state


def _str_list(v: object, where: str) -> tuple[str, ...]:
    """A list of strings; anything else is an error, never an empty (absent) fact."""
    if not isinstance(v, list) or not all(isinstance(x, str) for x in cast("list[object]", v)):
        raise LakeFormationError(f"{where} must be a list of strings")
    return tuple(cast("list[str]", v))


@dataclass(frozen=True)
class AccountState:
    """Account facts outside the plan that grant access LF-Tags do not show."""

    iam_allowed_principals: tuple[str, ...] = ()  # databases where the default is still on (8a.1)
    s3_access: Mapping[str, tuple[str, ...]] = field(default_factory=dict[str, tuple[str, ...]])  # 8a.3

    @classmethod
    def load(cls, text: str) -> AccountState:
        raw: object = yaml.safe_load(text)
        if raw is None:
            return cls()
        if not isinstance(raw, dict):
            raise LakeFormationError("account state must be a mapping")
        d = cast("dict[str, Any]", raw)
        unknown = set(d) - {"iam_allowed_principals", "s3_access"}
        if unknown:
            raise LakeFormationError(f"unknown account state keys {sorted(unknown)}")
        iap = _str_list(d.get("iam_allowed_principals", []), "iam_allowed_principals")
        s3: object = d.get("s3_access", {})
        if not isinstance(s3, dict):
            raise LakeFormationError("s3_access must map principal ids to lists of databases")
        access = {str(k): _str_list(v, f"s3_access.{k}") for k, v in cast("dict[object, object]", s3).items()}
        return cls(iap, access)


# --------------------------------------------------------------------------- plan


@dataclass(frozen=True)
class Grant:
    principal: str  # source principal id
    action: str
    permissions: tuple[str, ...]
    expression: tuple[tuple[str, tuple[str, ...]], ...]  # tag key -> allowed values; absent key: any
    source_rules: tuple[str, ...]


@dataclass(frozen=True)
class CellsFilter:
    principal: str
    action: str
    permissions: tuple[str, ...]
    table: str  # source Table id
    database: str  # LF DatabaseName
    table_name: str  # LF TableName
    filter_column: str
    columns: tuple[str, ...]  # source Column ids
    column_names: tuple[str, ...]
    row_values: tuple[str, ...]
    source_rules: tuple[str, ...]

    @property
    def name(self) -> str:
        return f"{self.table_name}__{self.principal}"

    def sql(self) -> str:
        vals = ", ".join("'" + v.replace("'", "''") + "'" for v in self.row_values)
        return f"{self.filter_column} IN ({vals})"


@dataclass(frozen=True)
class TagAssignment:
    level: str  # database | table | column
    source: str  # source entity id
    database: str  # LF DatabaseName
    table: str | None  # LF TableName (table and column levels)
    column: str | None  # column name (column level)
    tags: tuple[tuple[str, str], ...]  # tag key -> value

    def to_json(self) -> dict[str, Any]:
        kind = {"database": "Database", "table": "Table", "column": "TableWithColumns"}[self.level]
        return {"resource": {kind: self.source}, "tags": dict(self.tags)}


@dataclass
class LakeFormationPlan:
    config: Config
    grants: list[Grant]
    filters: list[CellsFilter]
    assignments: list[TagAssignment]
    report: list[dict[str, Any]]
    gaps: list[str]  # fail-closed points: the source allows, the plan does not
    account: AccountState = field(default_factory=AccountState)
    model: str = ""
    bindings: str = ""
    i6: ProofStatus | None = None
    i6_failing: list[str] = field(default_factory=list[str])
    i6_envs: list[Env] = field(default_factory=list[Env])
    i6_seconds: float = 0.0
    # refutations confirmed and minimised by the concrete evaluator (replay: MODEL_AND_BINDINGS => source)
    i6_counterexamples: list[tuple[Env, Minimised]] = field(default_factory=list[tuple[Env, Minimised]])
    completeness: dict[str, Any] | None = None
    # snapshot requests (principal id, action, resource type, resource id) the LF model allows
    allowed: set[tuple[str, str, str, str]] = field(default_factory=set[tuple[str, str, str, str]])

    def to_json(self) -> dict[str, Any]:
        c = self.config
        return {
            "format": "authztools/lakeformation-plan/1",
            "catalog_id": c.catalog_id,
            "lf_tags": {t.key: list(t.values) for t in c.tags},
            "tag_assignments": [a.to_json() for a in self.assignments],
            "grants": [
                {
                    "id": f"grant-{n}",
                    "principal": c.arn(g.principal),
                    "permissions": list(g.permissions),
                    "resource": {
                        "LFTagPolicy": {
                            "CatalogId": c.catalog_id,
                            "ResourceType": "TABLE",
                            "Expression": [{"TagKey": k, "TagValues": list(v)} for k, v in g.expression],
                        }
                    },
                    "grantable": False,
                    "source_rules": list(g.source_rules),
                }
                for n, g in enumerate(self.grants, start=1)
            ],
            "data_cells_filters": [
                {
                    "id": f"dcf-{f.name}",
                    "TableCatalogId": c.catalog_id,
                    "DatabaseName": f.database,
                    "TableName": f.table_name,
                    "Name": f.name,
                    "RowFilter": {"FilterExpression": f.sql()},
                    "ColumnNames": list(f.column_names),
                    "grant": {"principal": c.arn(f.principal), "permissions": list(f.permissions)},
                    "source_rules": list(f.source_rules),
                }
                for f in self.filters
            ],
            "admin": {
                "data_lake_admins": list(c.admins),
                "revoke_IAMAllowedPrincipals": sorted(
                    {a.database for a in self.assignments if a.level == "database"}
                ),
                "grantable": False,
            },
            "iam": {
                "note": "data roles get lakeformation:GetDataAccess and read-only glue:Get*; no s3:* on "
                "registered locations (hole class 8a.3)"
            },
            "translation_report": self.report,
            "completeness_gaps": self.gaps,
            "trust_base": self.trust_base(),
            "I6": None
            if self.i6 is None
            else {"status": self.i6.value, "failing": self.i6_failing, "completeness": self.completeness},
        }

    def trust_base(self) -> list[dict[str, str]]:
        out = [
            _tb(
                "platform-model",
                "LF grants combine as a union of tag-expression grants and data cells filters",
            ),
            _tb(
                "platform-model",
                "LF-Tags inherit database -> table -> column; a value assigned lower overrides",
            ),
            _tb(
                "platform-model",
                "a full-table grant sees every row; a data cells filter sees only its rows and columns",
            ),
            _tb(
                "data-binding",
                "the named roles and catalog resources have exactly the snapshot's attributes "
                "(lf_bindings.cedar)",
            ),
        ]
        c = self.config
        if c.role_type is not None:
            out.append(
                _tb(
                    "data-binding",
                    f"each IAM session is exactly one {c.role_type}; users' attributes are not pinned, "
                    "so the proof holds for every session-tag value",
                )
            )
            out.append(_tb("data-binding", session_tag_assumption(c)))
        if not self.account.iam_allowed_principals and not self.account.s3_access:
            out.append(
                _tb(
                    "platform-model",
                    "no IAMAllowedPrincipals grant and no IAM S3 access to registered "
                    "locations (hole classes 8a.1, 8a.3): checked against an account state when given",
                )
            )
        return out

    def write(self, out: Path) -> None:
        out.mkdir(parents=True, exist_ok=True)
        (out / "lf-plan.json").write_text(json.dumps(self.to_json(), indent=2) + "\n")
        (out / "lf_model.cedar").write_text(self.model)
        (out / "lf_bindings.cedar").write_text(self.bindings)
        (out / MODEL_AND_BINDINGS).write_text(self.model + "\n" + self.bindings)
        from authztools.translate.lakeformation.emit import PATHS, files  # noqa: PLC0415 - emit imports this module

        for rel in PATHS:  # never leave stale deployable output behind
            f = out / rel
            f.unlink(missing_ok=True)
            if f.parent != out and f.parent.is_dir() and not any(f.parent.iterdir()):
                f.parent.rmdir()
        if self.i6 is not ProofStatus.PROVED:
            return  # deployable output only for a proved plan
        for rel, text in files(self):
            (out / rel).parent.mkdir(parents=True, exist_ok=True)
            (out / rel).write_text(text)


def session_tag_assumption(cfg: Config) -> str:
    """Trust base: session tags come only from their declared sources (ngl.3)."""
    tags = "; ".join(f"{a} from {s}" for a, s in sorted(cfg.session_tags.items())) or "none declared"
    return (
        f"Session tags come only from the trusted IdP, never from the user ({tags}). The trust policy "
        f"of each IAM role named by a {cfg.role_type} allows sts:TagSession only for these keys, as "
        "asserted by that IdP; a user who can set their own tag chooses their own access"
    )


def _tb(kind: str, text: str) -> dict[str, str]:
    return {"kind": kind, "text": text}


# --------------------------------------------------------------------------- source


@dataclass
class Source:
    cfg: Config
    schema: dict[str, Any]
    rules: list[Rule]
    entities: list[dict[str, Any]]
    principals: list[str]  # grant subjects: source principals, or roles with role_type
    users: list[str]  # request principals in the snapshot (role mode: fixture users)

    def applies(self, action: str) -> set[str]:
        """LF levels (table, column, row) the action applies to."""
        at = _o(_o(_o(self.schema[""]["actions"]).get(action)).get("appliesTo"))
        rts = set(_strs(at.get("resourceTypes")))
        return {lv for lv in ("table", "column", "row") if self.cfg.types[lv] in rts}

    def of_type(self, level: str) -> list[dict[str, Any]]:
        return [e for e in self.entities if e["uid"]["type"] == self.cfg.types[level]]

    def parent_types(self, level: str) -> set[str]:
        et = _o(_o(self.schema[""]["entityTypes"]).get(self.cfg.types[level]))
        return set(_strs(et.get("memberOfTypes")))


def _walk(node: object) -> Iterator[dict[str, Any]]:
    if isinstance(node, dict):
        d = cast("dict[str, Any]", node)
        yield d
        for x in d.values():
            yield from _walk(x)
    elif isinstance(node, list):
        for x in cast("list[object]", node):
            yield from _walk(x)


def _check_source(est: dict[str, Any], cfg: Config) -> None:
    lf_types = {cfg.types[lv] for lv in ("database", "table", "column", "row")}
    has_attrs = {t.attribute for t in cfg.tags if t.kind == "has"}
    for pid, p in _o(est.get("staticPolicies")).items():
        for d in _walk(p):
            ent = _o(d.get("__entity")) or (d if {"type", "id"} <= set(d) else {})
            if ent.get("type") in lf_types:
                raise LakeFormationError(
                    f"policy {pid} names catalog resource {ent['type']}::{json.dumps(ent['id'])}: "
                    "LF tag grants cannot name individual resources"
                )
            attr = _o(d.get(".")).get("attr")
            if attr in has_attrs:
                raise LakeFormationError(
                    f"policy {pid} reads the value of .{attr}; LF tags only its presence (`has`)"
                )


def load_source(tc: Toolchain, schema_path: Path, policies: Path, entities: Path, cfg_text: str) -> Source:
    schema = tc.cedar.translate_schema(schema_path)
    cfg = load_config(cfg_text, schema)
    est = tc.cedar.translate_policy(policies)
    _check_source(est, cfg)
    if cfg.row_column and not any(t.kind == "has" and t.attribute == cfg.row_column for t in cfg.tags):
        raise LakeFormationError(f"row_filter needs a `has: {cfg.row_column}` tag (row-filtered tables)")
    ents = cast("list[dict[str, Any]]", json.loads(entities.read_text()))
    users = sorted(str(e["uid"]["id"]) for e in ents if e["uid"]["type"] == cfg.principal_type)
    principals = sorted(str(e["uid"]["id"]) for e in ents if e["uid"]["type"] == cfg.subject_type)
    arns = [cfg.arn(p) for p in principals]
    if len(set(arns)) != len(arns):
        raise LakeFormationError("role_arn maps distinct grant subjects to the same IAM role")
    return Source(cfg, schema, read_policies(est), ents, principals, users)


# --------------------------------------------------------------------------- lattice


def _placeholder(tag: Tag, schema: dict[str, Any], cfg: Config) -> object:
    a = _o(_o(_o(_o(schema[""]["entityTypes"]).get(cfg.types[tag.level])).get("shape")).get("attributes"))
    t = str(_o(a.get(tag.attribute)).get("name"))
    return {"String": "lf_filter_column", "Long": 0, "Bool": False}.get(t, "lf_filter_column")


def _attr_value(tag: Tag, value: str, src: Source) -> tuple[bool, object]:
    """(present, JSON value) of the tag's attribute for a tag value."""
    if tag.kind == "has":
        return value == "true", _placeholder(tag, src.schema, src.cfg)
    return True, tag.json[value]


@dataclass(frozen=True)
class Point:
    values: tuple[str, ...]  # in the order of `keys`
    table: str  # synthetic Table id


Columns = dict[str, list[tuple[tuple[str, ...], str]]]  # synthetic table -> (column point, column id)


def lattice(src: Source) -> tuple[list[str], list[dict[str, Any]], list[Point], Columns]:
    """Synthetic catalog: one table per (database x table) tag point, one column per column point.

    Returns the db+table keys, the synthetic entities, the table points and,
    per synthetic table, its (column point, column id) pairs.
    """
    cfg = src.cfg
    db_tags, tb_tags, col_tags = cfg.tags_at("database"), cfg.tags_at("table"), cfg.tags_at("column")
    keys = [t.key for t in db_tags + tb_tags]
    ents: list[dict[str, Any]] = []
    points: list[Point] = []
    columns: dict[str, list[tuple[tuple[str, ...], str]]] = {}

    def attrs(tags: list[Tag], vals: Sequence[str]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for t, v in zip(tags, vals, strict=True):
            present, jv = _attr_value(t, v, src)
            if present:
                out[t.attribute] = jv
        return out

    def parents(level: str, parent_level: str, pid: str) -> list[dict[str, str]]:
        pt = cfg.types[parent_level]
        return [{"type": pt, "id": pid}] if pt in src.parent_types(level) else []

    for n, dv in enumerate(itertools.product(*(t.values for t in db_tags))):
        db = f"{SYN}.d{n}"
        ents.append(
            {"uid": {"type": cfg.types["database"], "id": db}, "attrs": attrs(db_tags, dv), "parents": []}
        )
        for m, tv in enumerate(itertools.product(*(t.values for t in tb_tags))):
            tb = f"{db}.t{m}"
            a = attrs(tb_tags, tv) | {cfg.links["table"]: ref(cfg.types["database"], db)}
            ents.append(
                {
                    "uid": {"type": cfg.types["table"], "id": tb},
                    "attrs": a,
                    "parents": parents("table", "database", db),
                }
            )
            points.append(Point((*dv, *tv), tb))
            columns[tb] = []
            for k, cv in enumerate(itertools.product(*(t.values for t in col_tags))):
                col = f"{tb}.c{k}"
                a = attrs(col_tags, cv) | {cfg.links["column"]: ref(cfg.types["table"], tb)}
                ents.append(
                    {
                        "uid": {"type": cfg.types["column"], "id": col},
                        "attrs": a,
                        "parents": parents("column", "table", tb),
                    }
                )
                columns[tb].append((tuple(cv), col))
    return keys, ents, points, columns


def _rows_for(src: Source, table: str) -> list[tuple[str, dict[str, Any]]]:
    """One synthetic row per row-filter value, for a (synthetic or real) table."""
    cfg = src.cfg
    if cfg.row_attribute is None or cfg.row_value_type is None:
        return []
    out: list[tuple[str, dict[str, Any]]] = []
    for v in cfg.row_values:
        rid = f"{SYN}.row.{table}.{v}"
        out.append(
            (
                v,
                {
                    "uid": {"type": cfg.types["row"], "id": rid},
                    "attrs": {
                        cfg.links["row"]: ref(cfg.types["table"], table),
                        cfg.row_attribute: ref(cfg.row_value_type, v),
                    },
                    "parents": [{"type": cfg.types["table"], "id": table}]
                    if cfg.types["table"] in src.parent_types("row")
                    else [],
                },
            )
        )
    return out


def pack(points: Iterable[tuple[str, ...]], keys: Sequence[str]) -> list[dict[str, list[str]]]:
    """Exact cover of a set of tag points by boxes (key -> values): group by
    the first key, keep a group whose remainders form a product, else split
    on the next key; then merge first-key values with equal remainders."""
    pts = sorted(set(points))
    if not pts:
        return []
    if len(keys) == 1:
        return [{keys[0]: sorted({p[0] for p in pts})}]
    rest: dict[str, set[tuple[str, ...]]] = {}
    for p in pts:
        rest.setdefault(p[0], set()).add(p[1:])
    boxes: list[tuple[str, dict[str, list[str]]]] = []
    for v, rs in rest.items():
        cols = [sorted({r[i] for r in rs}) for i in range(len(keys) - 1)]
        if len(rs) == len(list(itertools.product(*cols))):
            boxes.append((v, dict(zip(keys[1:], cols, strict=True))))
        else:
            boxes.extend((v, sub) for sub in pack(rs, keys[1:]))
    merged: dict[str, tuple[list[str], dict[str, list[str]]]] = {}
    for v, box in boxes:
        merged.setdefault(json.dumps(box, sort_keys=True), ([], box))[0].append(v)
    return [{keys[0]: sorted(firsts), **box} for firsts, box in merged.values()]


# --------------------------------------------------------------------------- deciding


Request = tuple[str, str, str, str]  # principal id, action, resource type, resource id


def decide_all(
    tc: Toolchain, policies: Path, entities: Path, cfg: Config, reqs: Iterable[Request]
) -> dict[Request, tuple[str, ...] | None]:
    """Source decisions: the determining policies when allowed, None when denied."""
    todo = list(dict.fromkeys(reqs))
    batch = [(uid(cfg.principal_type, p), uid("Action", a), uid(rt, rid)) for p, a, rt, rid in todo]
    out: dict[Request, tuple[str, ...] | None] = {}
    for r, res in zip(todo, tc.cedar.authorize_batch(policies, entities, batch), strict=True):
        if res.decision is Decision.ERROR:
            raise LakeFormationError(f"cedar evaluation errors for {r}: {res.evaluation_errors}")
        out[r] = res.determining_policies if res.decision is Decision.ALLOW else None
    return out


def member_id(role: str) -> str:
    """Synthetic user standing for every session of `role`."""
    return f"{SYN}.member.{role}"


def _any_value(t: Mapping[str, Any], src: Source, hi: bool) -> tuple[bool, object]:
    """(known, a valid JSON value) of a schema type: the low or the high sample."""
    kind, name = t.get("type"), str(t.get("name", ""))
    ets = _o(src.schema[""]["entityTypes"])
    if kind == "Set":
        el = str(_o(t.get("element")).get("name", ""))
        ids = _strs(_o(ets.get(el)).get("enum"))
        return True, [ref(el, i) for i in ids] if hi else []
    if kind == "Record":
        return True, sample_attrs(_o(t.get("attributes")), src, hi)
    prim: dict[str, tuple[object, object]] = {
        "Long": (0, 1_000_000), "String": ("", "x"), "Bool": (False, True), "Boolean": (False, True),
    }  # fmt: skip
    for k in (str(kind), name):
        if k in prim:
            return True, prim[k][hi]
    extn = {"decimal": ("0.0", "1000000.0"), "ipaddr": ("0.0.0.0", "255.255.255.255")}  # noqa: S104 - a sample
    if name in extn:
        return True, {"__extn": {"fn": name, "arg": extn[name][hi]}}
    common = _o(_o(src.schema[""].get("commonTypes")).get(name))
    if common and name not in ets:  # a named common type: sample its definition
        return _any_value({**common, "required": t.get("required", True)}, src, hi)
    if name not in ets:
        return False, None  # an unknown extension type: not sampled here
    ids = _strs(_o(ets[name]).get("enum"))
    return True, ref(name, (ids[-1] if hi else ids[0]) if ids else f"{SYN}.any")


def sample_attrs(shape: Mapping[str, Any], src: Source, hi: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for a, spec in shape.items():
        if not _o(spec).get("required", True):
            continue
        known, v = _any_value(_o(spec), src, hi)
        if not known:
            raise LakeFormationError(
                f"cannot build a sample value for attribute {a!r}; give it a simpler type"
            )
        out[str(a)] = v
    return out


RESIDUAL_ATTR = re.compile(re.escape(f'"{SYN}.member.') + r'[^"]*"(?:\.| has )([A-Za-z_]\w*)')


def _decide_roles(
    tc: Toolchain, schema: Path, policies: Path, src: Source, ents: list[dict[str, Any]], workdir: Path,
    reqs: Iterable[Request],
) -> tuple[dict[Request, tuple[str, ...] | None], dict[Request, set[str]]]:  # fmt: skip
    """Role mode: a request is allowed only if the source allows it for a member of
    the role with every attribute value (TPE over unknown attributes). Returns the
    decisions and, per attribute-dependent request, the attributes it depends on."""
    cfg = src.cfg
    role_t, pt = str(cfg.role_type), cfg.principal_type
    todo = list(dict.fromkeys(reqs))
    roles = sorted({r[0] for r in todo})
    tf = workdir / "lf_tpe_entities.json"
    tf.write_text(
        json.dumps(
            ents
            + [
                {
                    "uid": {"type": pt, "id": member_id(r)},
                    "attrs": None,
                    "parents": [{"type": role_t, "id": r}],
                }
                for r in roles
            ]
        )
    )
    out: dict[Request, tuple[str, ...] | None] = {}
    depends: dict[Request, set[str]] = {}
    allowed: list[Request] = []
    for r in todo:
        role, a, rt, rid = r
        res = tc.cedar.tpe(
            schema, policies, tf, pt, uid("Action", a), rt, principal_eid=member_id(role), resource_eid=rid
        )
        if res.decision is Decision.ERROR:
            msg = "; ".join(m for d in res.diagnostics for m in d.flatten())
            raise LakeFormationError(f"cedar tpe failed for {r}: {msg}")
        out[r] = None
        if res.decision is Decision.ALLOW:
            allowed.append(r)
        elif res.decision is Decision.UNKNOWN:
            depends[r] = {m for x in res.live_residuals() for m in RESIDUAL_ATTR.findall(x.condition)}
    # Traceability: allowed for every value, so members with any values are allowed. Two
    # contrasting samples keep the rules that allow both (else either), not the sample's luck.
    shape = _o(_o(_o(_o(src.schema[""]["entityTypes"]).get(pt)).get("shape")).get("attributes"))
    batch = [(uid(pt, member_id(role)), uid("Action", a), uid(rt, rid)) for role, a, rt, rid in allowed]
    whys: list[list[set[str]]] = []
    for hi in (False, True):
        sample = sample_attrs(shape, src, hi)
        cf = workdir / "lf_member_entities.json"
        cf.write_text(
            json.dumps(
                ents
                + [
                    {
                        "uid": {"type": pt, "id": member_id(r)},
                        "attrs": sample,
                        "parents": [{"type": role_t, "id": r}],
                    }
                    for r in roles
                ]
            )
        )
        got: list[set[str]] = []
        for r, res in zip(allowed, tc.cedar.authorize_batch(policies, cf, batch), strict=True):
            if res.decision is not Decision.ALLOW:  # TPE and the evaluator disagree: never guess
                raise LakeFormationError(
                    f"tpe allows {r} for every attribute value, but cedar authorize does not"
                )
            got.append(set(res.determining_policies))
        whys.append(got)
    for r, lo, hi_ in zip(allowed, *whys, strict=True):
        out[r] = tuple(sorted(lo & hi_ or lo | hi_))
    return out, depends


def _decide(
    tc: Toolchain, src: Source, schema: Path, policies: Path, ents: list[dict[str, Any]], ef: Path,
    reqs: list[Request],
) -> tuple[dict[Request, tuple[str, ...] | None], list[str]]:  # fmt: skip
    """Compile-time decisions per grant subject (entities in `ef`), with the gaps they leave."""
    workdir = ef.parent
    if src.cfg.role_type is None:
        return decide_all(tc, policies, ef, src.cfg, reqs), []
    dec, depends = _decide_roles(tc, schema, policies, src, ents, workdir, reqs)
    return dec, _session_gaps(src.cfg, depends)


def _session_gaps(cfg: Config, depends: Mapping[Request, set[str]]) -> list[str]:
    """One fail-closed gap per (role, action) with attribute-dependent points."""
    by: dict[tuple[str, str], tuple[int, set[str]]] = {}
    for (role, a, _, _), attrs in depends.items():
        n, acc = by.get((role, a), (0, set[str]()))
        by[(role, a)] = (n + 1, acc | attrs)
    out: list[str] = []
    for (role, a), (n, attrs) in sorted(by.items()):
        on = ", ".join(sorted(attrs)) or "unknown attributes"
        out.append(
            f"{cfg.role_type}::{json.dumps(role)} {a}: {n} catalog point(s) allowed for some "
            f"session-tag values only (depends on {on}); not granted, since an unconditioned grant "
            "would reach every user of the role"
        )
    return out


# --------------------------------------------------------------------------- compile


def _real_tables_filtered(src: Source) -> list[dict[str, Any]]:
    c = src.cfg.row_column
    return [e for e in src.of_type("table") if c and c in _o(e.get("attrs"))]


def _lf_names(src: Source, table: dict[str, Any]) -> tuple[str, str]:
    db = str(_o(_o(table["attrs"][src.cfg.links["table"]]).get("__entity"))["id"])
    tid = str(table["uid"]["id"])
    return db, tid.removeprefix(f"{db}.")


def _compile(
    tc: Toolchain, src: Source, schema: Path, policies: Path, workdir: Path
) -> tuple[list[Grant], list[CellsFilter], list[str]]:
    cfg = src.cfg
    keys, syn, points, columns = lattice(src)
    col_keys = [t.key for t in cfg.tags_at("column")]
    defaults = tuple(str(t.default) for t in cfg.tags_at("column"))
    filtered = _real_tables_filtered(src)
    rf_key = next(
        (
            i
            for i, k in enumerate(keys)
            if tag_of(cfg, k).kind == "has" and tag_of(cfg, k).attribute == cfg.row_column
        ),
        None,
    )
    rows: dict[str, list[tuple[str, dict[str, Any]]]] = {p.table: _rows_for(src, p.table) for p in points}
    rows |= {str(t["uid"]["id"]): _rows_for(src, str(t["uid"]["id"])) for t in filtered}
    ents = src.entities + syn + [e for rs in rows.values() for _, e in rs]
    ef = workdir / "lf_compile_entities.json"
    ef.write_text(json.dumps(ents))
    T, C, R = cfg.types["table"], cfg.types["column"], cfg.types["row"]

    reqs = _compile_requests(src, points, columns, rows, filtered)
    dec, gaps = _decide(tc, src, schema, policies, ents, ef, reqs)

    grants: list[Grant] = []
    cells: list[CellsFilter] = []
    for p, a in itertools.product(src.principals, cfg.permissions):
        lv = src.applies(a)
        pts: set[tuple[str, ...]] = set()
        why: set[str] = set()
        for pt in points:
            by = dec[(p, a, T, pt.table)]
            if by is None:
                continue
            if "row" in lv:
                row_by = [dec[(p, a, R, str(e["uid"]["id"]))] for _, e in rows[pt.table]]
                if any(b is None for b in row_by):
                    if rf_key is None or pt.values[rf_key] != "true":
                        gaps.append(
                            f"{p} {a} {dict(zip(keys, pt.values, strict=True))}: only some rows "
                            "allowed on a table without a row-filter column; not granted"
                        )
                    continue  # row-filtered: a data cells filter per real table
                for b in row_by:
                    why.update(b or ())
            why.update(by)
            if "column" not in lv:
                pts.add(pt.values)
                continue
            allowed: list[tuple[str, ...]] = []
            for cv, col in columns[pt.table]:
                b = dec[(p, a, C, col)]
                if b is not None:
                    allowed.append(cv)
                    why.update(b)
            if defaults not in allowed:
                gaps.append(
                    f"{p} {a} {dict(zip(keys, pt.values, strict=True))}: no table access without "
                    "column access at the inherited tag values"
                )
                continue
            pts.update((*pt.values, *cv) for cv in allowed)
        all_keys = keys + (col_keys if "column" in lv else [])
        for box in pack(pts, all_keys):
            # every key stays: a key left out would also match resources without a valid tag (8a.5)
            expr = tuple((k, tuple(v for v in tag_of(cfg, k).values if v in box[k])) for k in all_keys)
            grants.append(Grant(p, a, cfg.permissions[a], expr, tuple(sorted(why))))
        if "row" in lv:
            cells += _filters(src, dec, p, a, filtered, rows, gaps)
    return grants, cells, gaps


def _compile_requests(
    src: Source,
    points: list[Point],
    columns: dict[str, list[tuple[tuple[str, ...], str]]],
    rows: dict[str, list[tuple[str, dict[str, Any]]]],
    filtered: list[dict[str, Any]],
) -> list[Request]:
    cfg = src.cfg
    T, C, R = cfg.types["table"], cfg.types["column"], cfg.types["row"]
    reqs: list[Request] = []
    for p, a in itertools.product(src.principals, cfg.permissions):
        lv = src.applies(a)
        for pt in points:
            reqs.append((p, a, T, pt.table))
            if "row" in lv:
                reqs += [(p, a, R, str(e["uid"]["id"])) for _, e in rows[pt.table]]
            if "column" in lv:
                reqs += [(p, a, C, col) for _, col in columns[pt.table]]
        if "row" in lv:
            for t in filtered:
                tid = str(t["uid"]["id"])
                reqs.append((p, a, T, tid))
                reqs += [(p, a, R, str(e["uid"]["id"])) for _, e in rows[tid]]
                reqs += [(p, a, C, str(c["uid"]["id"])) for c in _columns_of(src, tid)]
    return reqs


def tag_of(cfg: Config, key: str) -> Tag:
    return next(t for t in cfg.tags if t.key == key)


def _columns_of(src: Source, table: str) -> list[dict[str, Any]]:
    link = src.cfg.links["column"]
    return [
        c for c in src.of_type("column") if _o(_o(c["attrs"].get(link)).get("__entity")).get("id") == table
    ]


def _filters(
    src: Source,
    dec: dict[Request, tuple[str, ...] | None],
    p: str,
    a: str,
    tables: list[dict[str, Any]],
    rows: dict[str, list[tuple[str, dict[str, Any]]]],
    gaps: list[str],
) -> list[CellsFilter]:
    cfg = src.cfg
    T, C, R = cfg.types["table"], cfg.types["column"], cfg.types["row"]
    out: list[CellsFilter] = []
    for t in tables:
        tid = str(t["uid"]["id"])
        by = dec[(p, a, T, tid)]
        if by is None:
            continue
        rv = [(v, dec[(p, a, R, str(e["uid"]["id"]))]) for v, e in rows[tid]]
        allowed = [v for v, b in rv if b is not None]
        if len(allowed) == len(rv):
            continue  # the full-table tag grant covers it
        cols = [c for c in _columns_of(src, tid) if dec[(p, a, C, str(c["uid"]["id"]))] is not None]
        if not allowed or not cols:
            gaps.append(f"{p} {a} {T}::{json.dumps(tid)}: table allowed but no row or column is; not granted")
            continue
        why = set(by)
        for _, b in rv:
            why.update(b or ())
        for c in cols:
            why.update(dec[(p, a, C, str(c["uid"]["id"]))] or ())
        db, name = _lf_names(src, t)
        out.append(
            CellsFilter(
                p,
                a,
                cfg.permissions[a],
                tid,
                db,
                name,
                str(t["attrs"][cfg.row_column]),
                tuple(str(c["uid"]["id"]) for c in cols),
                tuple(str(c["uid"]["id"]).removeprefix(f"{tid}.") for c in cols),
                tuple(allowed),
                tuple(sorted(why)),
            )
        )
    return out


def _assignments(src: Source) -> list[TagAssignment]:
    cfg = src.cfg
    out: list[TagAssignment] = []
    lower = [t for t in cfg.tags if t.level == "column"]
    tables = {str(t["uid"]["id"]): _lf_names(src, t) for t in src.of_type("table")}
    for lv in ("database", "table", "column"):
        for e in src.of_type(lv):
            eid = str(e["uid"]["id"])
            tags: dict[str, str] = {}
            for t in cfg.tags_at(lv):
                v = t.value_of(_o(e.get("attrs")))
                if v is None:
                    raise LakeFormationError(
                        f"{e['uid']['type']}::{json.dumps(eid)} has no valid "
                        f"{t.attribute} for tag {t.key} (untagged resource, 8a.5)"
                    )
                if lv != "column" or v != t.default:
                    tags[t.key] = v
            if lv == "database":
                tags |= {t.key: str(t.default) for t in lower}
            if not tags:
                continue
            if lv == "database":
                out.append(TagAssignment(lv, eid, eid, None, None, tuple(tags.items())))
            elif lv == "table":
                db, name = tables[eid]
                out.append(TagAssignment(lv, eid, db, name, None, tuple(tags.items())))
            else:
                tid = str(_o(_o(e["attrs"].get(cfg.links["column"])).get("__entity")).get("id"))
                db, name = tables[tid]
                col = eid.removeprefix(f"{tid}.")
                out.append(TagAssignment(lv, eid, db, name, col, tuple(tags.items())))
    return out


# --------------------------------------------------------------------------- LF semantics model (Cedar)


def catalog_path(cfg: Config, rlevel: str, tlevel: str) -> str | None:
    """Cedar path from `resource` (at rlevel) to the entity at tlevel; None if tlevel is below."""
    lt, lc, lr = cfg.links["table"], cfg.links["column"], cfg.links["row"]
    return {
        ("table", "table"): "resource",
        ("table", "database"): f"resource.{lt}",
        ("column", "column"): "resource",
        ("column", "table"): f"resource.{lc}",
        ("column", "database"): f"resource.{lc}.{lt}",
        ("row", "table"): f"resource.{lr}",
        ("row", "database"): f"resource.{lr}.{lt}",
    }.get((rlevel, tlevel))


def tag_cond(cfg: Config, tag: Tag, rlevel: str, allowed: Sequence[str]) -> str:
    path = catalog_path(cfg, rlevel, tag.level)
    if path is None:  # the resource sits above the tag's level: it carries the inherited default
        return "true" if tag.default in allowed else "false"
    if set(allowed) == set(tag.values) and tag.kind != "rank":
        return "true"  # enum, Bool and presence always carry one of the values; a Long rank need not
    if tag.kind == "has":
        return (
            f"({path} has {tag.attribute})" if list(allowed) == ["true"] else f"!({path} has {tag.attribute})"
        )
    if tag.kind == "bool":
        return f"{path}.{tag.attribute}" if list(allowed) == ["true"] else f"!{path}.{tag.attribute}"
    lits = ", ".join(tag.cedar[v] for v in allowed)
    return f"[{lits}].contains({path}.{tag.attribute})"


def permit(pid: str, principal: str, action: str, rtype: str, conds: Sequence[str]) -> str | None:
    cs = [c for c in conds if c != "true"]
    if "false" in cs:
        return None
    when = f"\n  when {{ {' && '.join(cs)} }}" if cs else ""
    act = f"Action::{json.dumps(action)}"
    return f'@id("{pid}")\npermit ({principal}, action == {act}, resource is {rtype}){when};'


def render_model(plan: LakeFormationPlan, src: Source) -> str:
    cfg = plan.config
    out = ["// GENERATED: Lake Formation plan semantics as Cedar (trust base: LF model)"]
    for n, g in enumerate(plan.grants, start=1):
        expr = dict(g.expression)
        pr = cfg.scope(g.principal)
        for lv in sorted(src.applies(g.action)):
            conds = [tag_cond(cfg, tag_of(cfg, k), lv, v) for k, v in expr.items()]
            pol = permit(f"lf.grant.{n}.{lv}", pr, g.action, cfg.types[lv], conds)
            if pol:
                out.append(pol)
    for f in plan.filters:
        pr = cfg.scope(f.principal)
        tbl = uid(cfg.types["table"], f.table)
        act = f"Action::{json.dumps(f.action)}"
        cols = ", ".join(uid(cfg.types["column"], c) for c in f.columns)
        vals = ", ".join(uid(str(cfg.row_value_type), v) for v in f.row_values)
        out.append(f'@id("lf.dcf.{f.name}.table")\npermit ({pr}, action == {act}, resource == {tbl});')
        out.append(
            f'@id("lf.dcf.{f.name}.columns")\npermit ({pr}, action == {act}, resource is '
            f"{cfg.types['column']})\n  when {{ [{cols}].contains(resource) }};"
        )
        out.append(
            f'@id("lf.dcf.{f.name}.rows")\npermit ({pr}, action == {act}, resource is {cfg.types["row"]})\n'
            f"  when {{ resource.{cfg.links['row']} == {tbl} && "
            f"[{vals}].contains(resource.{cfg.row_attribute}) }};"
        )
    out += _account_permits(plan.account, src)
    return "\n\n".join(out) + "\n"


def _account_permits(acct: AccountState, src: Source) -> list[str]:
    cfg = src.cfg
    out: list[str] = []
    db_t = cfg.types["database"]
    for db in acct.iam_allowed_principals:
        for a in cfg.permissions:
            for lv in sorted(src.applies(a)):
                cond = f"{catalog_path(cfg, lv, 'database')} == {uid(db_t, db)}"
                pol = permit(
                    f"account.IAMAllowedPrincipals.{db}.{a}.{lv}", "principal", a, cfg.types[lv], [cond]
                )
                out.append(
                    "// IAMAllowedPrincipals still on: every IAM principal (hole class 8a.1)\n" + str(pol)
                )
    for p, dbs in acct.s3_access.items():
        for db in dbs:
            for a in (a for a, perms in cfg.permissions.items() if "SELECT" in perms):
                for lv in sorted(src.applies(a)):
                    cond = f"{catalog_path(cfg, lv, 'database')} == {uid(db_t, db)}"
                    pr = cfg.scope(p)
                    pol = permit(f"account.s3.{p}.{db}.{a}.{lv}", pr, a, cfg.types[lv], [cond])
                    out.append(
                        "// S3 read on the registered location: whole files, every row and column "
                        "(hole class 8a.3)\n" + str(pol)
                    )
    return out


def _lit(v: object) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int | str):
        return json.dumps(v)
    if isinstance(v, list):
        return "[" + ", ".join(_lit(x) for x in cast("list[object]", v)) + "]"
    d = _o(v)
    if "__entity" in d:
        e = _o(d["__entity"])
        return uid(str(e["type"]), str(e["id"]))
    if "__extn" in d:
        x = _o(d["__extn"])
        return f"{x['fn']}({json.dumps(x['arg'])})"
    return "{" + ", ".join(f"{json.dumps(k)}: {_lit(x)}" for k, x in d.items()) + "}"


def _pins(src: Source, etype: str, attrs: Mapping[str, Any], path: str) -> list[str]:
    shape = _o(_o(_o(_o(src.schema[""]["entityTypes"]).get(etype)).get("shape")).get("attributes"))
    out: list[str] = []
    for a in sorted(shape):
        optional = not _o(shape[a]).get("required", True)
        if a not in attrs:
            out.append(f"!({path} has {a})")
            continue
        pin = f"{path}.{a}.isEmpty()" if attrs[a] == [] else f"{path}.{a} == {_lit(attrs[a])}"
        out.append(f"({path} has {a} && {pin})" if optional else pin)
    return out


def render_bindings(src: Source) -> str:
    """Binding assumptions (trust base): the named roles and catalog
    resources have exactly the snapshot's attributes. Forbids on the LF side.
    With role_type, users are not pinned (every session-tag value), named roles
    are, and an IAM session is in exactly one role."""
    cfg = src.cfg
    out = [
        "// GENERATED: binding assumptions (trust base). Named roles and catalog resources",
        "// have exactly the attributes of the snapshot.",
    ]
    if cfg.role_type is not None:
        out.append("// Users in a role are not pinned: their attributes are session tags, any value.")
        out.append("// An IAM session is exactly one role, so a principal is in at most one named role.")
        for r1, r2 in itertools.combinations(src.principals, 2):
            both = f"principal in {uid(cfg.role_type, r1)} && principal in {uid(cfg.role_type, r2)}"
            out.append(f"forbid (principal, action, resource)\n  when {{ {both} }};")
    if cfg.role_type is not None:  # named roles keep the snapshot's attributes; their users do not
        for e in src.entities:
            if e["uid"]["type"] != cfg.role_type or str(e["uid"]["id"]) not in src.principals:
                continue
            r = uid(cfg.role_type, str(e["uid"]["id"]))
            pins = _pins(src, cfg.role_type, _o(e.get("attrs")), r)
            if pins:
                out.append(f"forbid (principal, action, resource)\n  unless {{ {' && '.join(pins)} }};")
    for e in src.entities:
        if cfg.role_type is not None or e["uid"]["type"] != cfg.principal_type:
            continue
        pins = _pins(src, cfg.principal_type, _o(e.get("attrs")), "principal")
        if pins:
            out.append(
                f"forbid (principal == {uid(cfg.principal_type, str(e['uid']['id']))}, action, resource)\n"
                f"  unless {{ {' && '.join(pins)} }};"
            )
    for lv in ("database", "table", "column"):
        for e in src.of_type(lv):
            eref = uid(cfg.types[lv], str(e["uid"]["id"]))
            for rl in ("table", "column", "row"):
                path = catalog_path(cfg, rl, lv)
                if path is None or (rl == "row" and cfg.row_attribute is None):
                    continue
                pins = _pins(src, cfg.types[lv], _o(e.get("attrs")), path)
                out.append(
                    f"forbid (principal, action, resource is {cfg.types[rl]})\n"
                    f"  when {{ {path} == {eref} && !({' && '.join(pins) or 'true'}) }};"
                )
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- I6


def i6_envs(src: Source) -> list[Env]:
    out: list[Env] = []
    for a in src.cfg.permissions:
        for lv in sorted(src.applies(a)):
            out.append((src.cfg.principal_type, uid("Action", a), src.cfg.types[lv]))
    return out


def prove_i6(
    tc: Toolchain, plan: LakeFormationPlan, src: Source, schema: Path, policies: Path, workdir: Path
) -> tuple[ProofStatus, list[str]]:
    lhs = workdir / MODEL_AND_BINDINGS
    lhs.write_text(plan.model + "\n" + plan.bindings)
    v = tc.cedar.validate(schema, lhs, strict=True)
    if not v.valid:  # a rendering bug, not a property of the source
        msg = "; ".join(m for d in v.diagnostics for m in d.flatten())
        raise LakeFormationError(f"the generated LF model does not validate against the schema: {msg}")
    statuses: set[ProofStatus] = set()
    failing: list[str] = []
    plan.i6_envs = i6_envs(src)
    for env in plan.i6_envs:
        r = tc.cedar.implies(env, schema, lhs, policies)
        plan.i6_seconds += r.seconds
        statuses.add(r.status)
        if r.status is not ProofStatus.PROVED:
            detail = ""
            if r.counterexample is not None:
                detail = (
                    f": {r.counterexample.principal} {r.counterexample.action} {r.counterexample.resource}"
                )
            if r.status is ProofStatus.REFUTED and r.counterexample is not None:
                try:
                    m = minimise(tc, Replay("implies", env, schema, (lhs, policies)), r.counterexample)
                    plan.i6_counterexamples.append((env, m))
                except CounterexampleError as e:
                    detail += f" (not confirmed by the concrete evaluator: {e})"
            failing.append(f"{' '.join(env)} {r.status.value}{detail}")
    if not failing:
        return ProofStatus.PROVED, []
    if statuses <= {ProofStatus.PROVED, ProofStatus.REFUTED}:
        return ProofStatus.REFUTED, failing
    return ProofStatus.ERROR, failing


def check_completeness(
    tc: Toolchain, plan: LakeFormationPlan, src: Source, policies: Path, entities: Path, workdir: Path
) -> dict[str, Any]:
    """Exhaustive over the snapshot: every role x mapped action x catalog resource."""
    cfg = src.cfg
    model = workdir / "lf_model.cedar"
    model.write_text(plan.model)
    reqs: list[Request] = []
    for p, a in itertools.product(src.users, cfg.permissions):
        for lv in sorted(src.applies(a)):
            reqs += [(p, a, cfg.types[lv], str(e["uid"]["id"])) for e in src.of_type(lv)]
    s = decide_all(tc, policies, entities, cfg, reqs)
    m = decide_all(tc, model, entities, cfg, reqs)
    plan.allowed = {r for r in reqs if m[r] is not None}

    def show(r: Request) -> str:
        return f"{r[0]} {r[1]} {r[2]}::{json.dumps(r[3])}"

    missed = [r for r in reqs if s[r] is not None and m[r] is None]
    by_rule: dict[str, list[dict[str, str]]] = {}
    for r in missed:  # per allowing source rule, for the audit report
        req = {
            "principal": uid(cfg.principal_type, r[0]),
            "action": uid("Action", r[1]),
            "resource": uid(r[2], r[3]),
        }
        for rule in s[r] or ():
            by_rule.setdefault(rule, []).append(req)
    return {
        "assurance": "exhaustive (snapshot)",
        "requests": len(reqs),
        "source_allows_lf_denies": [show(r) for r in missed],
        "lf_allows_source_denies": [show(r) for r in reqs if s[r] is None and m[r] is not None],
        "gaps_by_rule": by_rule,
    }


# --------------------------------------------------------------------------- report


def _report(src: Source, grants: list[Grant], filters: list[CellsFilter]) -> list[dict[str, Any]]:
    """Per source rule: how LF enforces it. Rules off the catalog (agent plane) are left out."""
    cfg = src.cfg
    used = {r for g in grants for r in g.source_rules} | {r for f in filters for r in f.source_rules}
    lf_types = {cfg.types[lv] for lv in ("database", "table", "column", "row")}
    out: list[dict[str, Any]] = []
    for r in src.rules:
        rtype = r.resource.get("entity_type") or _o(r.resource.get("entity")).get("type")
        if rtype is not None and rtype not in lf_types:
            continue
        acts = scope_actions(r, src)
        data = acts & set(cfg.permissions)
        other = {a for a in acts - data if _applies_to(src, a) & lf_types}
        if data and r.effect == "forbid":
            out.append(
                {
                    "rule": r.id,
                    "status": "translated",
                    "via": "narrowing: denied tag points are never granted",
                }
            )
        elif data:
            status = "translated" if r.id in used else "not-granted"
            via = (
                "tag-expression grants / data cells filters"
                if r.id in used
                else "allows no role in the snapshot"
            )
            out.append({"rule": r.id, "status": status, "via": via})
        elif other and r.effect == "forbid":
            out.append(
                {
                    "rule": r.id,
                    "status": "translated",
                    "via": "absence of grants: only data lake admins "
                    "hold LF admin permissions, and no grant is GRANTABLE",
                }
            )
        elif other:
            out.append(
                {
                    "rule": r.id,
                    "status": "untranslatable",
                    "via": "not emitted (fail closed): "
                    f"actions {sorted(other)} have no LF permission mapping",
                }
            )
    return out


def _actions(src: Source) -> dict[str, dict[str, Any]]:
    return {str(k): _o(v) for k, v in _o(src.schema[""]["actions"]).items()}


def _applies_to(src: Source, action: str) -> set[str]:
    return set(_strs(_o(_actions(src)[action].get("appliesTo")).get("resourceTypes")))


def scope_actions(r: Rule, src: Source) -> set[str]:
    """Concrete actions (with appliesTo) the rule's action scope can match."""
    acts = _actions(src)
    concrete = {a for a, spec in acts.items() if spec.get("appliesTo")}
    if r.action.get("op") == "All":
        return concrete
    ids = set(_strs([_o(x).get("id") for x in cast("list[object]", r.action.get("entities", []))]))
    if "entity" in r.action:
        ids.add(str(_o(r.action["entity"])["id"]))
    if r.action.get("op") == "==":
        return ids & concrete
    out: set[str] = set()
    for a in concrete:
        seen, todo = {a}, [a]
        while todo:
            for g in _strs(
                [_o(x).get("id") for x in cast("list[object]", acts.get(todo.pop(), {}).get("memberOf", []))]
            ):
                if g not in seen:
                    seen.add(g)
                    todo.append(g)
        if seen & ids:
            out.add(a)
    return out


# --------------------------------------------------------------------------- entry point


def translate(
    tc: Toolchain,
    schema: Path,
    policies: Path,
    entities: Path,
    config_text: str,
    *,
    account: AccountState | None = None,
    prove: bool = True,
) -> LakeFormationPlan:
    src = load_source(tc, schema, policies, entities, config_text)
    with tempfile.TemporaryDirectory(prefix="authztools-lf-") as d:
        work = Path(d)
        grants, filters, gaps = _compile(tc, src, schema, policies, work)
        plan = LakeFormationPlan(
            src.cfg,
            grants,
            filters,
            _assignments(src),
            _report(src, grants, filters),
            gaps,
            account or AccountState(),
        )
        plan.model = render_model(plan, src)
        plan.bindings = render_bindings(src)
        if prove:
            plan.i6, plan.i6_failing = prove_i6(tc, plan, src, schema, policies, work)
            plan.completeness = check_completeness(tc, plan, src, policies, entities, work)
    return plan

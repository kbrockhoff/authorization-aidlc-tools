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
"""

from __future__ import annotations

import itertools
import json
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


def _ref(t: str, i: str) -> dict[str, Any]:
    return {"__entity": {"type": t, "id": i}}


def _uid(t: str, i: str) -> str:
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


def _tb(kind: str, text: str) -> dict[str, str]:
    return {"kind": kind, "text": text}


# --------------------------------------------------------------------------- source


@dataclass
class _Source:
    cfg: Config
    schema: dict[str, Any]
    rules: list[Rule]
    entities: list[dict[str, Any]]
    principals: list[str]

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


def _load(tc: Toolchain, schema_path: Path, policies: Path, entities: Path, cfg_text: str) -> _Source:
    schema = tc.cedar.translate_schema(schema_path)
    cfg = load_config(cfg_text, schema)
    est = tc.cedar.translate_policy(policies)
    _check_source(est, cfg)
    if cfg.row_column and not any(t.kind == "has" and t.attribute == cfg.row_column for t in cfg.tags):
        raise LakeFormationError(f"row_filter needs a `has: {cfg.row_column}` tag (row-filtered tables)")
    ents = cast("list[dict[str, Any]]", json.loads(entities.read_text()))
    principals = sorted(str(e["uid"]["id"]) for e in ents if e["uid"]["type"] == cfg.principal_type)
    arns = [cfg.arn(p) for p in principals]
    if len(set(arns)) != len(arns):
        raise LakeFormationError("role_arn maps distinct source principals to the same IAM role")
    return _Source(cfg, schema, read_policies(est), ents, principals)


# --------------------------------------------------------------------------- lattice


def _placeholder(tag: Tag, schema: dict[str, Any], cfg: Config) -> object:
    a = _o(_o(_o(_o(schema[""]["entityTypes"]).get(cfg.types[tag.level])).get("shape")).get("attributes"))
    t = str(_o(a.get(tag.attribute)).get("name"))
    return {"String": "lf_filter_column", "Long": 0, "Bool": False}.get(t, "lf_filter_column")


def _attr_value(tag: Tag, value: str, src: _Source) -> tuple[bool, object]:
    """(present, JSON value) of the tag's attribute for a tag value."""
    if tag.kind == "has":
        return value == "true", _placeholder(tag, src.schema, src.cfg)
    return True, tag.json[value]


@dataclass(frozen=True)
class _Point:
    values: tuple[str, ...]  # in the order of `keys`
    table: str  # synthetic Table id


Columns = dict[str, list[tuple[tuple[str, ...], str]]]  # synthetic table -> (column point, column id)


def _lattice(src: _Source) -> tuple[list[str], list[dict[str, Any]], list[_Point], Columns]:
    """Synthetic catalog: one table per (database x table) tag point, one column per column point.

    Returns the db+table keys, the synthetic entities, the table points and,
    per synthetic table, its (column point, column id) pairs.
    """
    cfg = src.cfg
    db_tags, tb_tags, col_tags = cfg.tags_at("database"), cfg.tags_at("table"), cfg.tags_at("column")
    keys = [t.key for t in db_tags + tb_tags]
    ents: list[dict[str, Any]] = []
    points: list[_Point] = []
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
            a = attrs(tb_tags, tv) | {cfg.links["table"]: _ref(cfg.types["database"], db)}
            ents.append(
                {
                    "uid": {"type": cfg.types["table"], "id": tb},
                    "attrs": a,
                    "parents": parents("table", "database", db),
                }
            )
            points.append(_Point((*dv, *tv), tb))
            columns[tb] = []
            for k, cv in enumerate(itertools.product(*(t.values for t in col_tags))):
                col = f"{tb}.c{k}"
                a = attrs(col_tags, cv) | {cfg.links["column"]: _ref(cfg.types["table"], tb)}
                ents.append(
                    {
                        "uid": {"type": cfg.types["column"], "id": col},
                        "attrs": a,
                        "parents": parents("column", "table", tb),
                    }
                )
                columns[tb].append((tuple(cv), col))
    return keys, ents, points, columns


def _rows_for(src: _Source, table: str) -> list[tuple[str, dict[str, Any]]]:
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
                        cfg.links["row"]: _ref(cfg.types["table"], table),
                        cfg.row_attribute: _ref(cfg.row_value_type, v),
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


def _decide_all(
    tc: Toolchain, policies: Path, entities: Path, cfg: Config, reqs: Iterable[Request]
) -> dict[Request, tuple[str, ...] | None]:
    """Source decisions: the determining policies when allowed, None when denied."""
    todo = list(dict.fromkeys(reqs))
    batch = [(_uid(cfg.principal_type, p), _uid("Action", a), _uid(rt, rid)) for p, a, rt, rid in todo]
    out: dict[Request, tuple[str, ...] | None] = {}
    for r, res in zip(todo, tc.cedar.authorize_batch(policies, entities, batch), strict=True):
        if res.decision is Decision.ERROR:
            raise LakeFormationError(f"cedar evaluation errors for {r}: {res.evaluation_errors}")
        out[r] = res.determining_policies if res.decision is Decision.ALLOW else None
    return out


# --------------------------------------------------------------------------- compile


def _real_tables_filtered(src: _Source) -> list[dict[str, Any]]:
    c = src.cfg.row_column
    return [e for e in src.of_type("table") if c and c in _o(e.get("attrs"))]


def _lf_names(src: _Source, table: dict[str, Any]) -> tuple[str, str]:
    db = str(_o(_o(table["attrs"][src.cfg.links["table"]]).get("__entity"))["id"])
    tid = str(table["uid"]["id"])
    return db, tid.removeprefix(f"{db}.")


def _compile(
    tc: Toolchain, src: _Source, policies: Path, workdir: Path
) -> tuple[list[Grant], list[CellsFilter], list[str]]:
    cfg = src.cfg
    keys, syn, points, columns = _lattice(src)
    col_keys = [t.key for t in cfg.tags_at("column")]
    defaults = tuple(str(t.default) for t in cfg.tags_at("column"))
    filtered = _real_tables_filtered(src)
    rf_key = next(
        (
            i
            for i, k in enumerate(keys)
            if _tag(cfg, k).kind == "has" and _tag(cfg, k).attribute == cfg.row_column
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
    dec = _decide_all(tc, policies, ef, cfg, reqs)

    grants: list[Grant] = []
    cells: list[CellsFilter] = []
    gaps: list[str] = []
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
            expr = tuple((k, tuple(v for v in _tag(cfg, k).values if v in box[k])) for k in all_keys)
            grants.append(Grant(p, a, cfg.permissions[a], expr, tuple(sorted(why))))
        if "row" in lv:
            cells += _filters(src, dec, p, a, filtered, rows, gaps)
    return grants, cells, gaps


def _compile_requests(
    src: _Source,
    points: list[_Point],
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


def _tag(cfg: Config, key: str) -> Tag:
    return next(t for t in cfg.tags if t.key == key)


def _columns_of(src: _Source, table: str) -> list[dict[str, Any]]:
    link = src.cfg.links["column"]
    return [
        c for c in src.of_type("column") if _o(_o(c["attrs"].get(link)).get("__entity")).get("id") == table
    ]


def _filters(
    src: _Source,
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


def _assignments(src: _Source) -> list[TagAssignment]:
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


def _path(cfg: Config, rlevel: str, tlevel: str) -> str | None:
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


def _tag_cond(cfg: Config, tag: Tag, rlevel: str, allowed: Sequence[str]) -> str:
    path = _path(cfg, rlevel, tag.level)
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


def _permit(pid: str, principal: str, action: str, rtype: str, conds: Sequence[str]) -> str | None:
    cs = [c for c in conds if c != "true"]
    if "false" in cs:
        return None
    when = f"\n  when {{ {' && '.join(cs)} }}" if cs else ""
    act = f"Action::{json.dumps(action)}"
    return f'@id("{pid}")\npermit ({principal}, action == {act}, resource is {rtype}){when};'


def render_model(plan: LakeFormationPlan, src: _Source) -> str:
    cfg = plan.config
    out = ["// GENERATED: Lake Formation plan semantics as Cedar (trust base: LF model)"]
    for n, g in enumerate(plan.grants, start=1):
        expr = dict(g.expression)
        pr = f"principal == {_uid(cfg.principal_type, g.principal)}"
        for lv in sorted(src.applies(g.action)):
            conds = [_tag_cond(cfg, _tag(cfg, k), lv, v) for k, v in expr.items()]
            pol = _permit(f"lf.grant.{n}.{lv}", pr, g.action, cfg.types[lv], conds)
            if pol:
                out.append(pol)
    for f in plan.filters:
        pr = f"principal == {_uid(cfg.principal_type, f.principal)}"
        tbl = _uid(cfg.types["table"], f.table)
        act = f"Action::{json.dumps(f.action)}"
        cols = ", ".join(_uid(cfg.types["column"], c) for c in f.columns)
        vals = ", ".join(_uid(str(cfg.row_value_type), v) for v in f.row_values)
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


def _account_permits(acct: AccountState, src: _Source) -> list[str]:
    cfg = src.cfg
    out: list[str] = []
    db_t = cfg.types["database"]
    for db in acct.iam_allowed_principals:
        for a in cfg.permissions:
            for lv in sorted(src.applies(a)):
                cond = f"{_path(cfg, lv, 'database')} == {_uid(db_t, db)}"
                pol = _permit(
                    f"account.IAMAllowedPrincipals.{db}.{a}.{lv}", "principal", a, cfg.types[lv], [cond]
                )
                out.append(
                    "// IAMAllowedPrincipals still on: every IAM principal (hole class 8a.1)\n" + str(pol)
                )
    for p, dbs in acct.s3_access.items():
        for db in dbs:
            for a in (a for a, perms in cfg.permissions.items() if "SELECT" in perms):
                for lv in sorted(src.applies(a)):
                    cond = f"{_path(cfg, lv, 'database')} == {_uid(db_t, db)}"
                    pr = f"principal == {_uid(cfg.principal_type, p)}"
                    pol = _permit(f"account.s3.{p}.{db}.{a}.{lv}", pr, a, cfg.types[lv], [cond])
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
        return _uid(str(e["type"]), str(e["id"]))
    if "__extn" in d:
        x = _o(d["__extn"])
        return f"{x['fn']}({json.dumps(x['arg'])})"
    return "{" + ", ".join(f"{json.dumps(k)}: {_lit(x)}" for k, x in d.items()) + "}"


def _pins(src: _Source, etype: str, attrs: Mapping[str, Any], path: str) -> list[str]:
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


def render_bindings(src: _Source) -> str:
    """Binding assumptions (trust base): the named roles and catalog
    resources have exactly the snapshot's attributes. Forbids on the LF side."""
    cfg = src.cfg
    out = [
        "// GENERATED: binding assumptions (trust base). Named roles and catalog resources",
        "// have exactly the attributes of the snapshot.",
    ]
    for e in src.entities:
        if e["uid"]["type"] != cfg.principal_type:
            continue
        pins = _pins(src, cfg.principal_type, _o(e.get("attrs")), "principal")
        if pins:
            out.append(
                f"forbid (principal == {_uid(cfg.principal_type, str(e['uid']['id']))}, action, resource)\n"
                f"  unless {{ {' && '.join(pins)} }};"
            )
    for lv in ("database", "table", "column"):
        for e in src.of_type(lv):
            ref = _uid(cfg.types[lv], str(e["uid"]["id"]))
            for rl in ("table", "column", "row"):
                path = _path(cfg, rl, lv)
                if path is None or (rl == "row" and cfg.row_attribute is None):
                    continue
                pins = _pins(src, cfg.types[lv], _o(e.get("attrs")), path)
                out.append(
                    f"forbid (principal, action, resource is {cfg.types[rl]})\n"
                    f"  when {{ {path} == {ref} && !({' && '.join(pins) or 'true'}) }};"
                )
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- I6


def _envs(src: _Source) -> list[Env]:
    out: list[Env] = []
    for a in src.cfg.permissions:
        for lv in sorted(src.applies(a)):
            out.append((src.cfg.principal_type, _uid("Action", a), src.cfg.types[lv]))
    return out


def prove_i6(
    tc: Toolchain, plan: LakeFormationPlan, src: _Source, schema: Path, policies: Path, workdir: Path
) -> tuple[ProofStatus, list[str]]:
    lhs = workdir / MODEL_AND_BINDINGS
    lhs.write_text(plan.model + "\n" + plan.bindings)
    v = tc.cedar.validate(schema, lhs, strict=True)
    if not v.valid:  # a rendering bug, not a property of the source
        msg = "; ".join(m for d in v.diagnostics for m in d.flatten())
        raise LakeFormationError(f"the generated LF model does not validate against the schema: {msg}")
    statuses: set[ProofStatus] = set()
    failing: list[str] = []
    plan.i6_envs = _envs(src)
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
    tc: Toolchain, plan: LakeFormationPlan, src: _Source, policies: Path, entities: Path, workdir: Path
) -> dict[str, Any]:
    """Exhaustive over the snapshot: every role x mapped action x catalog resource."""
    cfg = src.cfg
    model = workdir / "lf_model.cedar"
    model.write_text(plan.model)
    reqs: list[Request] = []
    for p, a in itertools.product(src.principals, cfg.permissions):
        for lv in sorted(src.applies(a)):
            reqs += [(p, a, cfg.types[lv], str(e["uid"]["id"])) for e in src.of_type(lv)]
    s = _decide_all(tc, policies, entities, cfg, reqs)
    m = _decide_all(tc, model, entities, cfg, reqs)
    plan.allowed = {r for r in reqs if m[r] is not None}

    def show(r: Request) -> str:
        return f"{r[0]} {r[1]} {r[2]}::{json.dumps(r[3])}"

    return {
        "assurance": "exhaustive (snapshot)",
        "requests": len(reqs),
        "source_allows_lf_denies": [show(r) for r in reqs if s[r] is not None and m[r] is None],
        "lf_allows_source_denies": [show(r) for r in reqs if s[r] is None and m[r] is not None],
    }


# --------------------------------------------------------------------------- report


def _report(src: _Source, grants: list[Grant], filters: list[CellsFilter]) -> list[dict[str, Any]]:
    """Per source rule: how LF enforces it. Rules off the catalog (agent plane) are left out."""
    cfg = src.cfg
    used = {r for g in grants for r in g.source_rules} | {r for f in filters for r in f.source_rules}
    lf_types = {cfg.types[lv] for lv in ("database", "table", "column", "row")}
    out: list[dict[str, Any]] = []
    for r in src.rules:
        rtype = r.resource.get("entity_type") or _o(r.resource.get("entity")).get("type")
        if rtype is not None and rtype not in lf_types:
            continue
        acts = _scope_actions(r, src)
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


def _actions(src: _Source) -> dict[str, dict[str, Any]]:
    return {str(k): _o(v) for k, v in _o(src.schema[""]["actions"]).items()}


def _applies_to(src: _Source, action: str) -> set[str]:
    return set(_strs(_o(_actions(src)[action].get("appliesTo")).get("resourceTypes")))


def _scope_actions(r: Rule, src: _Source) -> set[str]:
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
    src = _load(tc, schema, policies, entities, config_text)
    with tempfile.TemporaryDirectory(prefix="authztools-lf-") as d:
        work = Path(d)
        grants, filters, gaps = _compile(tc, src, policies, work)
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

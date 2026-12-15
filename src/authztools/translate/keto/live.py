"""Live checks of a Keto translation against a real Keto (authztools-nst).

- `diff`: exhaustive differential check on the snapshot. A local Keto is
  started with the generated config, OPL and tuples, and every request in
  the snapshot domain is checked against the real Cedar evaluator. Keto
  allowing what Cedar denies is a hole. This catches what the SymCC proof
  on the Cedar model cannot see: Keto's depth limits (spike mutant K4).
- `drift`: compare the tuples in a running Keto with a fresh translation
  of the current snapshot. The tool owns every tuple (ADR-0002), so any
  difference is drift. A missing tuple in a relation read under `!`
  (including a stale materialised forbid) fails open, so it fails the run.
  Every namespace loaded on the server is scanned, so tuples left behind in
  a namespace the schema no longer has are drift too. A relation read both
  under `!` and without it fails open on any difference.
"""

from __future__ import annotations

import itertools
import json
import tempfile
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, cast

from authztools.toolchain import Decision, KetoCheck, KetoClient, Toolchain
from authztools.translate.keto.model import (
    And,
    Const,
    Expr,
    KetoTuple,
    Mat,
    Not,
    Or,
    Rel,
    SubjectSet,
    TranslationError,
    Ttu,
)
from authztools.translate.keto.translator import KetoTranslation

Context = dict[str, bool]


@dataclass(frozen=True)
class DiffRow:
    principal: str
    action: str
    resource: str  # Namespace:object
    context: Context
    cedar: str
    keto: str


@dataclass
class DiffResult:
    requests: int = 0
    holes: list[DiffRow] = field(default_factory=list[DiffRow])  # Keto allows, Cedar denies
    gaps: list[DiffRow] = field(default_factory=list[DiffRow])  # Cedar allows, Keto denies: reported rule
    unexplained_gaps: list[DiffRow] = field(default_factory=list[DiffRow])  # ... and no rule explains it
    errors: list[DiffRow] = field(default_factory=list[DiffRow])

    @property
    def passed(self) -> bool:
        """No holes, no errors, and every deny Keto adds is explained by a reported
        fail-closed folding (otherwise it is a silent deny, e.g. depth exhaustion)."""
        return not self.holes and not self.errors and not self.unexplained_gaps

    def to_json(self) -> dict[str, Any]:
        def rows(rs: list[DiffRow]) -> list[dict[str, Any]]:
            return [asdict(r) for r in rs]

        return {
            "assurance": "exhaustive (snapshot)",
            "requests": self.requests,
            "soundness_violations": rows(self.holes),
            "completeness_gaps": rows(self.gaps),
            "unexplained_gaps": rows(self.unexplained_gaps),
            "errors": rows(self.errors),
        }


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def contexts(schema: dict[str, Any], action: str) -> list[Context]:
    """Every context record for `action`. Only boolean attributes can be
    enumerated; anything else makes the snapshot domain non-exhaustive."""
    spec = _o(_o(_o(schema.get(""))).get("actions")).get(action)
    ctx = _o(_o(_o(spec).get("appliesTo")).get("context"))
    attrs = _o(ctx.get("attributes"))
    names: list[str] = []
    for name, a in attrs.items():
        ad = _o(a)
        is_bool = ad.get("type") == "Boolean" or (
            ad.get("type") == "EntityOrCommon" and ad.get("name") == "Bool"
        )
        if not is_bool:
            raise TranslationError(
                f"cannot enumerate context attribute {action}.{name} ({ad}) for the live diff"
            )
        if ad.get("required") is False:
            raise TranslationError(
                f"optional context attribute {action}.{name} is not supported by the live diff"
            )
        names.append(name)
    return [
        dict(zip(names, vals, strict=True)) for vals in itertools.product((False, True), repeat=len(names))
    ]


def requests(
    t: KetoTranslation, entities: list[dict[str, Any]]
) -> Iterator[tuple[str, str, str, str, Context]]:
    """(principal, action, namespace, object, context) over the snapshot domain."""
    enc = t.encoding
    principals = sorted(str(e["uid"]["id"]) for e in entities if e["uid"]["type"] == enc.principal_type)
    objects = sorted(
        (str(e["uid"]["type"]), str(e["uid"]["id"])) for e in entities if e["uid"]["type"] in enc.actions
    )
    for u in principals:
        for ns, obj in objects:
            for act in enc.actions[ns]:
                for ctx in contexts(t.model_schema, act):
                    yield u, act, ns, obj, ctx


def _keto_namespaces(t: KetoTranslation) -> list[str]:
    return [t.encoding.principal_type, *sorted(t.encoding.group_types), *t.encoding.namespaces]


def source_text(e: Expr) -> str:
    """A model body in source vocabulary: the fail-closed translation, evaluable by Cedar."""
    match e:
        case Rel(relation=r):
            return f"principal in resource.{r}"
        case Ttu(via=v, relation=r):
            return f"principal in resource.{v}.{r}"
        case Mat(expr=x):
            return f"({x})"
        case Const(value=v):
            return "true" if v else "false"
        case And(left=a, right=b):
            return f"({source_text(a)} && {source_text(b)})"
        case Or(left=a, right=b):
            return f"({source_text(a)} || {source_text(b)})"
        case Not(arg=a):
            return f"!({source_text(a)})"
        case _:
            raise TranslationError(f"cannot render {e!r} for the live diff")


def _fail_closed_policy(t: KetoTranslation, ns: str, act: str, out: Path) -> Path:
    body = source_text(t.permits[(ns, act)])
    out.write_text(
        f"permit (principal, action == Action::{json.dumps(act)}, resource is {ns})\nwhen {{ {body} }};\n"
    )
    return out


def diff(tc: Toolchain, t: KetoTranslation, schema: Path, policies: Path, entities: Path) -> DiffResult:
    """Serve `t` on a local Keto and compare every snapshot request with Cedar."""
    ents = cast("list[dict[str, Any]]", json.loads(entities.read_text()))
    files = t.files()
    omitted = set(t.omitted_permits)
    res = DiffResult()
    work = tempfile.TemporaryDirectory(prefix="authztools-keto-diff-")
    fail_closed: dict[tuple[str, str], Path] = {}

    def explained(u: str, act: str, ns: str, obj: str, ctx: Context) -> bool:
        """A gap is explained only if the fail-closed translation itself denies this request."""
        if (ns, act) not in fail_closed:
            fail_closed[(ns, act)] = _fail_closed_policy(t, ns, act, Path(work.name) / f"{ns}.{act}.cedar")
        enc = t.encoding
        r = tc.cedar.authorize(
            fail_closed[(ns, act)], entities, f"{enc.principal_type}::{json.dumps(u)}",
            f"Action::{json.dumps(act)}", f"{ns}::{json.dumps(obj)}", ctx, schema=schema,
        )  # fmt: skip
        return r.decision is Decision.DENY and not r.evaluation_errors

    with work, tc.keto_server(files["keto.yml"], files["namespaces.keto.ts"], _keto_namespaces(t)) as keto:
        keto.write(x.to_json() for x in t.tuples)
        for u, act, ns, obj, ctx in requests(t, ents):
            enc = t.encoding
            c = tc.cedar.authorize(
                policies, entities, f"{enc.principal_type}::{json.dumps(u)}",
                f"Action::{json.dumps(act)}", f"{ns}::{json.dumps(obj)}", ctx, schema=schema,
            )  # fmt: skip
            k = keto.check(ns, obj, act, u)
            kd = k.outcome.value if k.outcome is not KetoCheck.ERROR else f"error: {k.detail}"
            if k.outcome is KetoCheck.MISSING_RELATION:
                # Always asked: a permit missing from the OPL is a deny only if the translator omitted it.
                kd = "deny" if f"{ns}.{act}" in omitted else f"error: permit {act} missing from OPL"
            row = DiffRow(u, act, f"{ns}:{obj}", ctx, c.decision.value, kd)
            res.requests += 1
            if c.evaluation_errors and c.decision is not Decision.ERROR:
                row = DiffRow(u, act, f"{ns}:{obj}", ctx, "error: " + "; ".join(c.evaluation_errors), kd)
            if c.decision is Decision.ERROR or c.evaluation_errors or kd.startswith("error"):
                res.errors.append(row)
            elif kd == "allow" and c.decision is not Decision.ALLOW:
                res.holes.append(row)
            elif c.decision is Decision.ALLOW and kd != "allow":
                ok = explained(u, act, ns, obj, ctx)
                (res.gaps if ok else res.unexplained_gaps).append(row)
    return res


# --------------------------------------------------------------------------- drift


@dataclass(frozen=True)
class DriftItem:
    # excess-grant | missing-exclusion | missing-grant | excess-exclusion | excess-mixed | missing-mixed
    kind: str
    tuple: dict[str, Any]
    materialised: bool = False

    @property
    def fails_open(self) -> bool:
        return self.kind in ("excess-grant", "missing-exclusion", "excess-mixed", "missing-mixed")


@dataclass
class DriftResult:
    items: list[DriftItem] = field(default_factory=list[DriftItem])

    @property
    def passed(self) -> bool:
        return not any(i.fails_open for i in self.items)

    def to_json(self) -> dict[str, Any]:
        return {
            "drift": [
                {"kind": i.kind, "materialised": i.materialised, "fails_open": i.fails_open, "tuple": i.tuple}
                for i in self.items
            ]
        }


def _from_keto_json(d: dict[str, Any]) -> KetoTuple:
    s = _o(d.get("subject_set"))
    if s:
        sset = SubjectSet(str(s.get("namespace")), str(s.get("object")), str(s.get("relation") or ""))
        return KetoTuple(str(d["namespace"]), str(d["object"]), str(d["relation"]), subject_set=sset)
    return KetoTuple(
        str(d["namespace"]), str(d["object"]), str(d["relation"]), subject_id=str(d["subject_id"])
    )


def drift(keto: KetoClient, expected: KetoTranslation) -> DriftResult:
    """Live tuples vs a fresh translation of the current snapshot."""
    live: set[KetoTuple] = set()
    for ns in sorted(set(_keto_namespaces(expected)) | keto.namespaces()):
        live |= {_from_keto_json(d) for d in keto.list_tuples(ns)}
    want = set(expected.tuples)
    mats = {m.name for m in expected.materialised}

    def role(t: KetoTuple) -> str:
        pol = expected.polarity.get((t.namespace, t.relation), frozenset({False}))
        return "mixed" if len(pol) > 1 else ("exclusion" if True in pol else "grant")

    out: list[DriftItem] = []
    for t in sorted(live - want, key=KetoTuple.sort_key):
        out.append(DriftItem(f"excess-{role(t)}", t.to_json(), t.relation in mats))
    for t in sorted(want - live, key=KetoTuple.sort_key):
        out.append(DriftItem(f"missing-{role(t)}", t.to_json(), t.relation in mats))
    return DriftResult(out)


# --------------------------------------------------------------------------- deployed configuration


@dataclass
class LiveCheckResult:
    """A running Keto against the attested configuration (OPL + tuples), request by request."""

    requests: int = 0
    wrongly_allowed: list[tuple[str, str, str, str]] = field(default_factory=list[tuple[str, str, str, str]])
    wrongly_denied: list[tuple[str, str, str, str]] = field(default_factory=list[tuple[str, str, str, str]])
    errors: list[tuple[str, str, str, str, str]] = field(default_factory=list[tuple[str, str, str, str, str]])

    @property
    def passed(self) -> bool:
        return not (self.wrongly_allowed or self.wrongly_denied or self.errors)

    def to_json(self) -> dict[str, Any]:
        def rows(rs: list[tuple[str, str, str, str]]) -> list[dict[str, str]]:
            return [{"subject": u, "action": a, "namespace": n, "object": o} for u, a, n, o in rs]

        return {
            "requests": self.requests,
            "wrongly_allowed": rows(self.wrongly_allowed),
            "wrongly_denied": rows(self.wrongly_denied),
            "errors": [
                {"subject": u, "action": a, "namespace": n, "object": o, "detail": d}
                for u, a, n, o, d in self.errors
            ],
        }


def verify_live(keto: KetoClient, t: KetoTranslation, entities: Path) -> LiveCheckResult:
    """Does the running Keto answer every snapshot request as the attested OPL and tuples do?

    Tuples alone do not say which OPL the server evaluates: an OPL-only change leaves them
    as they were, and a stale OPL still answers. This black-box check catches it (and any
    tuple drift) by comparing each answer with the offline evaluator (translate/keto/evaluate.py).
    """
    from authztools.translate.keto.evaluate import Evaluator  # noqa: PLC0415 - avoids an import cycle

    ev = Evaluator(t)
    omitted = set(t.omitted_permits)
    ents = cast("list[dict[str, Any]]", json.loads(entities.read_text()))
    res = LiveCheckResult()
    seen: set[tuple[str, str, str, str]] = set()
    for u, act, ns, obj, _ in requests(t, ents):
        key = (u, act, ns, obj)
        if key in seen:  # request context does not reach Keto
            continue
        seen.add(key)
        res.requests += 1
        k = keto.check(ns, obj, act, u)
        if k.outcome is KetoCheck.ERROR:
            res.errors.append((*key, k.detail))
            continue
        if k.outcome is KetoCheck.MISSING_RELATION:
            if f"{ns}.{act}" not in omitted:
                res.errors.append((*key, f"permit {act} is missing from the deployed OPL (stale OPL?)"))
                continue
            allowed = False
        else:
            allowed = k.outcome is KetoCheck.ALLOW
        expected = ev.allows(u, act, ns, obj)
        if allowed and not expected:
            res.wrongly_allowed.append(key)
        elif expected and not allowed:
            res.wrongly_denied.append(key)
    return res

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
"""

from __future__ import annotations

import itertools
import json
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, cast

from authztools.toolchain import Decision, KetoCheck, KetoClient, Toolchain
from authztools.translate.keto.model import KetoTuple, SubjectSet, TranslationError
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


def diff(tc: Toolchain, t: KetoTranslation, schema: Path, policies: Path, entities: Path) -> DiffResult:
    """Serve `t` on a local Keto and compare every snapshot request with Cedar."""
    ents = cast("list[dict[str, Any]]", json.loads(entities.read_text()))
    files = t.files()
    omitted = set(t.omitted_permits)
    folded = {f.rule for f in t.foldings}
    res = DiffResult()
    with tc.keto_server(files["keto.yml"], files["namespaces.keto.ts"], _keto_namespaces(t)) as keto:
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
            if c.decision is Decision.ERROR or kd.startswith("error"):
                res.errors.append(row)
            elif kd == "allow" and c.decision is not Decision.ALLOW:
                res.holes.append(row)
            elif c.decision is Decision.ALLOW and kd != "allow":
                explained = any(r in folded for r in t.sources[(ns, act)])
                (res.gaps if explained else res.unexplained_gaps).append(row)
    return res


# --------------------------------------------------------------------------- drift


@dataclass(frozen=True)
class DriftItem:
    kind: str  # excess-grant | missing-exclusion | missing-grant | excess-exclusion
    tuple: dict[str, Any]
    materialised: bool = False

    @property
    def fails_open(self) -> bool:
        return self.kind in ("excess-grant", "missing-exclusion")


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
    for ns in _keto_namespaces(expected):
        live |= {_from_keto_json(d) for d in keto.list_tuples(ns)}
    want = set(expected.tuples)
    mats = {m.name for m in expected.materialised}
    negated = expected.negated_relations
    out: list[DriftItem] = []
    for t in sorted(live - want, key=KetoTuple.sort_key):
        kind = "excess-exclusion" if t.relation in negated else "excess-grant"
        out.append(DriftItem(kind, t.to_json(), t.relation in mats))
    for t in sorted(want - live, key=KetoTuple.sort_key):
        kind = "missing-exclusion" if t.relation in negated else "missing-grant"
        out.append(DriftItem(kind, t.to_json(), t.relation in mats))
    return DriftResult(out)

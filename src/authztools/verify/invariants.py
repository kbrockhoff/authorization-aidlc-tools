"""Invariants as SymCC queries over every request environment (authztools-rzv).

An invariant is a list of checks. Each check is one SymCC query kind,
optionally an envelope (the right-hand policy set of `implies`), and a
`where` filter selecting request environments (principal type, action,
resource type) of the schema:

```yaml
invariants:
  - id: I1
    title: PII confidentiality
    checks:
      - query: implies
        envelope: envelopes/I1_pii.cedar          # relative to this file
        where: {actions: [read], resources: [Column]}
  - id: I3
    checks:
      - query: implies
        envelope_tpe:                             # derived: TPE residual of the policy itself
          {principal_type: User, action: read, resource_type: Table, resource_eid: sales.customers}
        where: {actions: [crm___lookup_customer]}
  - id: I4
    checks:
      - query: always-denies
        where:                                    # a list is OR; keys within one filter are AND
          - {action_groups: [Destructive]}
          - {actions_matching: "crm___future*"}
```

Filter keys: `principals`, `resources` (entity types), `actions` (ids),
`action_groups` (transitive membership), `actions_matching` (glob).

An invariant is **proved** only if every query is VERIFIED. Any DOES NOT
HOLD is **refuted**, and its counterexample is confirmed and minimised
with the concrete evaluator before it is reported. Anything else (error,
unknown, a filter that matches no environment) is a failure, never a pass.
"""

from __future__ import annotations

import fnmatch
import json
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import yaml

from authztools.toolchain import ProofResult, ProofStatus, Toolchain
from authztools.verify.counterexample import CounterexampleError, Minimised, Replay, minimise, record

Env = tuple[str, str, str]
QUERIES_WITH_ENVELOPE = {"implies", "equivalent", "disjoint"}


class InvariantError(ValueError):
    """The invariant declarations are invalid."""


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def _strs(v: object) -> list[str]:
    if isinstance(v, str):
        return [v]
    return [str(x) for x in cast("list[object]", v)] if isinstance(v, list) else []


# --------------------------------------------------------------------------- environments


@dataclass(frozen=True)
class SchemaEnvs:
    envs: tuple[Env, ...]
    groups: dict[str, frozenset[str]]  # action id -> groups it is (transitively) in

    @classmethod
    def of(cls, schema: dict[str, Any]) -> SchemaEnvs:
        if len(schema) != 1:
            raise InvariantError("verify supports a schema with one namespace")
        ns, body = next(iter(schema.items()))
        pre = f"{ns}::" if ns else ""
        actions = {k: _o(v) for k, v in _o(_o(body).get("actions")).items()}
        groups: dict[str, frozenset[str]] = {}
        for a in actions:
            seen: set[str] = set()
            todo = [a]
            while todo:
                for m in cast("list[object]", actions.get(todo.pop(), {}).get("memberOf", [])):
                    g = str(_o(m).get("id"))
                    if g not in seen:
                        seen.add(g)
                        todo.append(g)
            groups[a] = frozenset(seen)
        envs: list[Env] = []
        for a, spec in actions.items():
            at = _o(spec.get("appliesTo"))
            for p in _strs(at.get("principalTypes")):
                for r in _strs(at.get("resourceTypes")):
                    envs.append((pre + p, f"{pre}Action::{json.dumps(a)}", pre + r))
        return cls(tuple(envs), groups)

    def select(self, where: object) -> list[Env]:
        filters = [_o(w) for w in cast("list[object]", where)] if isinstance(where, list) else [_o(where)]
        out: list[Env] = []
        for env in self.envs:
            if any(self._match(env, f) for f in filters) and env not in out:
                out.append(env)
        return out

    def _match(self, env: Env, f: dict[str, Any]) -> bool:
        unknown = set(f) - {"principals", "resources", "actions", "action_groups", "actions_matching"}
        if unknown:
            raise InvariantError(f"unknown where keys {sorted(unknown)}")
        p, a, r = env
        action = json.loads(a.split("::", 1)[1] if a.startswith("Action::") else a.rsplit("Action::", 1)[1])
        tests = [
            "principals" not in f or p.rsplit("::", 1)[-1] in _strs(f["principals"]),
            "resources" not in f or r.rsplit("::", 1)[-1] in _strs(f["resources"]),
            "actions" not in f or action in _strs(f["actions"]),
            "action_groups" not in f
            or bool(self.groups.get(action, frozenset()) & set(_strs(f["action_groups"]))),
            "actions_matching" not in f
            or any(fnmatch.fnmatchcase(action, g) for g in _strs(f["actions_matching"])),
        ]
        return all(tests)


# --------------------------------------------------------------------------- declarations


@dataclass(frozen=True)
class Check:
    query: str
    where: object
    envelope: Path | None = None
    envelope_tpe: dict[str, str] | None = None


@dataclass(frozen=True)
class Invariant:
    id: str
    title: str
    checks: tuple[Check, ...]


def load(path: Path) -> list[Invariant]:
    doc = _o(yaml.safe_load(path.read_text()))
    out: list[Invariant] = []
    seen: set[str] = set()
    for raw in cast("list[object]", doc.get("invariants", [])):
        d = _o(raw)
        iid = str(d.get("id", ""))
        if not iid or iid in seen:
            raise InvariantError(f"invariant id {iid!r} missing or duplicated")
        seen.add(iid)
        checks: list[Check] = []
        for c in cast("list[object]", d.get("checks", [])):
            cd = _o(c)
            q = str(cd.get("query", ""))
            env = cd.get("envelope")
            tpe = cd.get("envelope_tpe")
            if q in QUERIES_WITH_ENVELOPE and (env is None) == (tpe is None):
                raise InvariantError(f"{iid}: {q} needs exactly one of envelope / envelope_tpe")
            if q not in QUERIES_WITH_ENVELOPE and (env is not None or tpe is not None):
                raise InvariantError(f"{iid}: {q} takes no envelope")
            checks.append(
                Check(
                    query=q,
                    where=cd.get("where", {}),
                    envelope=(path.parent / str(env)) if env is not None else None,
                    envelope_tpe={str(k): str(v) for k, v in _o(tpe).items()} if tpe is not None else None,
                )
            )
        if not checks:
            raise InvariantError(f"{iid}: no checks")
        out.append(Invariant(iid, str(d.get("title", "")), tuple(checks)))
    return out


# --------------------------------------------------------------------------- running


@dataclass
class QueryOutcome:
    env: Env
    query: str
    result: ProofResult
    envelope: str | None = None
    counterexample: dict[str, Any] | None = None  # audit report record, confirmed and minimised
    replay: Replay | None = None
    note: str | None = None


@dataclass
class InvariantResult:
    invariant: Invariant
    status: ProofStatus
    outcomes: list[QueryOutcome] = field(default_factory=list[QueryOutcome])
    note: str | None = None

    @property
    def queries(self) -> int:
        return len(self.outcomes)

    @property
    def seconds(self) -> float:
        return round(sum(o.result.seconds for o in self.outcomes), 3)

    def failing(self) -> list[QueryOutcome]:
        return [o for o in self.outcomes if o.result.status is not ProofStatus.PROVED]


def tpe_envelope(
    tc: Toolchain, schema: Path, policies: Path, entities: Path, spec: dict[str, str], out: Path
) -> Path:
    """The policy set's own TPE residual for one concrete request shape, as an envelope."""
    r = tc.cedar.tpe(
        schema, policies, entities, spec["principal_type"], f"Action::{json.dumps(spec['action'])}",
        spec["resource_type"], principal_eid=spec.get("principal_eid"), resource_eid=spec.get("resource_eid"),
    )  # fmt: skip
    if r.decision.value == "error":
        msg = "; ".join(m for d in r.diagnostics for m in d.flatten())
        raise InvariantError(f"TPE for envelope {spec} failed: {msg}")
    lines = [f"// GENERATED: TPE residual of the policy for {json.dumps(spec, sort_keys=True)}"]
    if r.decision.value == "allow":
        # Decided ALLOW: the envelope allows everything in this shape (an empty set would deny all).
        lines.append("permit (principal, action, resource);")
    elif r.decision.value == "deny":
        lines.append("// decided DENY: no residual permits; the empty policy set denies every request")
    residuals = r.live_residuals() if r.decision.value not in ("allow", "deny") else ()
    for res in residuals:
        ann = "".join(f"@{k}({json.dumps(v)})\n" for k, v in res.annotations)
        lines.append(f"{ann}{res.effect} (principal, action, resource) when {{ {res.condition} }};")
    out.write_text("\n".join(lines) + "\n")
    return out


def _status(outcomes: Iterable[QueryOutcome]) -> ProofStatus:
    st = {o.result.status for o in outcomes}
    if st <= {ProofStatus.PROVED}:
        return ProofStatus.PROVED
    if st <= {ProofStatus.PROVED, ProofStatus.REFUTED}:
        return ProofStatus.REFUTED
    return (
        ProofStatus.UNKNOWN
        if ProofStatus.UNKNOWN in st and ProofStatus.ERROR not in st
        else ProofStatus.ERROR
    )


def verify(
    tc: Toolchain,
    schema: Path,
    policies: Path,
    entities: Path,
    invariants: list[Invariant],
    *,
    workdir: Path | None = None,
) -> list[InvariantResult]:
    envs = SchemaEnvs.of(tc.cedar.translate_schema(schema))
    tmp = tempfile.TemporaryDirectory(prefix="authztools-verify-") if workdir is None else None
    work = Path(tmp.name) if tmp is not None else cast("Path", workdir)
    work.mkdir(parents=True, exist_ok=True)
    out: list[InvariantResult] = []
    try:
        for inv in invariants:
            outcomes: list[QueryOutcome] = []
            note = None
            for i, check in enumerate(inv.checks):
                selected = envs.select(check.where)
                if not selected:
                    note = f"check {i + 1} ({check.query}) matches no request environment"
                    continue
                envelope = check.envelope
                if check.envelope_tpe is not None:
                    envelope = tpe_envelope(tc, schema, policies, entities, check.envelope_tpe,
                                            work / f"{inv.id}.{i}.tpe.cedar")  # fmt: skip
                files = (policies,) if envelope is None else (policies, envelope)
                for env in selected:
                    r = tc.cedar.symcc(check.query, env, schema, *files)
                    o = QueryOutcome(env, check.query, r, None if envelope is None else str(envelope))
                    if r.status is ProofStatus.REFUTED and r.counterexample is not None:
                        rp = Replay(check.query, env, schema, files)
                        try:
                            m: Minimised = minimise(tc, rp, r.counterexample)
                            o.counterexample, o.replay = record(f"cx-{inv.id}-{len(outcomes) + 1}", m), rp
                        except CounterexampleError as e:
                            o.note = f"counterexample not confirmed by the concrete evaluator: {e}"
                    outcomes.append(o)
            status = ProofStatus.ERROR if note else _status(outcomes)
            out.append(InvariantResult(inv, status, outcomes, note))
    finally:
        if tmp is not None:
            tmp.cleanup()
    return out


def summary(results: list[InvariantResult]) -> dict[str, Any]:
    return {
        r.invariant.id: {
            "title": r.invariant.title,
            "status": r.status.value,
            "queries": r.queries,
            "seconds": r.seconds,
            **({"note": r.note} if r.note else {}),
            "failing": [
                {
                    "env": list(o.env),
                    "query": o.query,
                    "status": o.result.status.value,
                    "counterexample": o.counterexample["id"] if o.counterexample else None,
                    **({"note": o.note} if o.note else {}),
                }
                for o in r.failing()
            ],
        }
        for r in results
    }

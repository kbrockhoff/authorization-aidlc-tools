"""Turn a raw SymCC counterexample into a reportable one (authztools-5di;
docs/design/audit-report.md §5.2).

SymCC lists every entity in the environment and may pick extreme values
(clearance 9223372036854775806). Before a counterexample is reported it is:

1. converted to a concrete Cedar request and entity slice;
2. confirmed with the concrete evaluator (`cedar authorize`) on every
   policy set of the query: a counterexample that does not reproduce is
   an error, never reported;
3. minimised: entities, attributes and set elements are dropped, and
   numbers, decimals and strings are simplified towards 0 / "" (within
   any declared domains), as long as the violation still reproduces;
4. given readable entity ids, and confirmed again.
"""

from __future__ import annotations

import copy
import json
import tempfile
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from authztools.toolchain import AuthorizeResult, Counterexample, Decision, Toolchain
from authztools.verify.values import parse_uid, parse_value, uid_text

Env = tuple[str, str, str]
Path_ = tuple[Any, ...]

# query -> violation predicate over the decisions of its policy sets, in order
VIOLATION: dict[str, Callable[[list[Decision]], bool]] = {
    "implies": lambda d: d == [Decision.ALLOW, Decision.DENY],
    "always-denies": lambda d: d == [Decision.ALLOW],
    "always-allows": lambda d: d == [Decision.DENY],
    "equivalent": lambda d: Decision.ERROR not in d and d[0] != d[1],
    "disjoint": lambda d: d == [Decision.ALLOW, Decision.ALLOW],
}
LONG_CANDIDATES = (0, 1, -1, 2, -2, 3, 4, 5, 10, 100)
DECIMAL_CANDIDATES = ("0.0", "1.0", "-1.0")


class CounterexampleError(Exception):
    """The counterexample could not be confirmed or replayed."""


@dataclass(frozen=True)
class Replay:
    """What to evaluate: the query and its policy sets, in query order.
    The first policy set is the subject (the policy whose decision is wrong)."""

    query: str
    env: Env
    schema: Path
    policies: tuple[Path, ...]


@dataclass
class Slice:
    principal: str
    action: str
    resource: str
    context: dict[str, Any]
    entities: list[dict[str, Any]]

    def request(self) -> dict[str, Any]:
        r: dict[str, Any] = {"principal": self.principal, "action": self.action, "resource": self.resource}
        if self.context:
            r["context"] = self.context
        return r


@dataclass
class Minimised:
    slice: Slice
    results: list[AuthorizeResult]
    evaluations: int = 0
    dropped_entities: int = 0
    notes: list[str] = field(default_factory=list[str])

    @property
    def decisions(self) -> list[Decision]:
        return [r.decision for r in self.results]


def concrete(cex: Counterexample) -> Slice:
    """Concrete request and entities (action entities come from the schema)."""
    entities: list[dict[str, Any]] = []
    for e in cex.entities:
        uid = parse_uid(e.uid)
        if uid["type"] == "Action" or uid["type"].endswith("::Action"):
            continue
        attrs: Any = parse_value("{" + " ".join(e.body) + "}") if e.body else {}
        entities.append({"uid": uid, "attrs": attrs, "parents": [parse_uid(p) for p in e.parents]})
    ctx = parse_value(cex.context)
    if not isinstance(ctx, dict):
        raise CounterexampleError(f"context is not a record: {cex.context!r}")
    return Slice(cex.principal, cex.action, cex.resource, cast("dict[str, Any]", ctx), entities)


def evaluate(tc: Toolchain, replay: Replay, s: Slice) -> list[AuthorizeResult]:
    with tempfile.TemporaryDirectory(prefix="authztools-cx-") as d:
        ef = Path(d) / "entities.json"
        ef.write_text(json.dumps(s.entities))
        return [
            tc.cedar.authorize(p, ef, s.principal, s.action, s.resource, s.context, schema=replay.schema)
            for p in replay.policies
        ]


def violated(query: str, results: list[AuthorizeResult]) -> bool:
    return VIOLATION[query]([r.decision for r in results])


# --------------------------------------------------------------------------- slice editing


def _leaves(v: Any, path: Path_) -> Iterator[tuple[Path_, Any]]:
    yield path, v
    if isinstance(v, dict) and "__entity" not in v and "__extn" not in v:
        for k, x in cast("dict[str, Any]", v).items():
            yield from _leaves(x, (*path, k))
    elif isinstance(v, list):
        for i, x in enumerate(cast("list[Any]", v)):
            yield from _leaves(x, (*path, i))


def _all_leaves(s: Slice) -> list[tuple[Path_, Any]]:
    out: list[tuple[Path_, Any]] = []
    for i, e in enumerate(s.entities):
        out += [p for p in _leaves(e["attrs"], ("entity", i)) if len(p[0]) > 2]
    out += [p for p in _leaves(s.context, ("context",)) if len(p[0]) > 1]
    return out


def _container(s: Slice, path: Path_) -> Any:
    root: Any = s.context if path[0] == "context" else cast("dict[str, Any]", s.entities[path[1]]["attrs"])
    for k in path[(1 if path[0] == "context" else 2) : -1]:
        root = root[k]
    return root


def _edited(s: Slice, path: Path_, value: Any = None, delete: bool = False) -> Slice:
    t = copy.deepcopy(s)
    c = _container(t, path)
    if delete:
        del c[path[-1]]
    else:
        c[path[-1]] = value
    return t


def _simpler(v: Any, domain: tuple[int, int] | None) -> list[Any]:
    if isinstance(v, bool):
        return [False] if v else []
    if isinstance(v, int):
        lo, hi = domain if domain else (None, None)
        cands = [c for c in LONG_CANDIDATES if (lo is None or c >= lo) and (hi is None or c <= hi)]
        if domain and not (domain[0] <= v <= domain[1]):
            cands.append(min(max(v, domain[0]), domain[1]))  # clamp into the declared domain
        return [c for c in cands if abs(c) < abs(v) or (domain and not domain[0] <= v <= domain[1])]
    if isinstance(v, str):
        return [""] if v else []
    if isinstance(v, dict) and "__extn" in v:
        ext = cast("dict[str, Any]", v["__extn"])
        if ext.get("fn") == "decimal":
            return [
                {"__extn": {"fn": "decimal", "arg": a}} for a in DECIMAL_CANDIDATES if a != ext.get("arg")
            ]
    return []


def _rename(s: Slice) -> Slice:
    """Give entities that SymCC left with an empty id a readable id."""
    mapping: dict[tuple[str, str], str] = {}
    uids = [e["uid"] for e in s.entities] + [parse_uid(s.principal), parse_uid(s.resource)]
    used = {(u["type"], u["id"]) for u in uids}
    for u in uids:
        t, i = u["type"], u["id"]
        if i == "" and (t, i) not in mapping:
            base = t.split("::")[-1].lower()
            new, n = base, 1
            while (t, new) in used:
                n += 1
                new = f"{base}-{n}"
            used.add((t, new))
            mapping[(t, i)] = new

    def fix(v: Any) -> Any:
        if isinstance(v, dict):
            d = cast("dict[str, Any]", v)
            if "__entity" in d:
                u = cast("dict[str, str]", d["__entity"])
                return {"__entity": {"type": u["type"], "id": mapping.get((u["type"], u["id"]), u["id"])}}
            return {k: fix(x) for k, x in d.items()}
        if isinstance(v, list):
            return [fix(x) for x in cast("list[Any]", v)]
        return v

    def fix_uid_text(text: str) -> str:
        return uid_text(fix({"__entity": parse_uid(text)})["__entity"])

    entities = [
        {
            "uid": fix({"__entity": e["uid"]})["__entity"],
            "attrs": fix(e["attrs"]),
            "parents": fix(e["parents"]),
        }
        for e in s.entities
    ]
    return Slice(fix_uid_text(s.principal), s.action, fix_uid_text(s.resource), fix(s.context), entities)


def minimise(
    tc: Toolchain,
    replay: Replay,
    cex: Counterexample,
    domains: Mapping[tuple[str, str], tuple[int, int]] | None = None,
) -> Minimised:
    """Confirm, minimise and re-confirm a counterexample.

    `domains` maps (entity type or "context", attribute) to the inclusive
    range lint enforces; numbers are clamped into it.
    """
    domains = domains or {}
    count = 0

    def ok(s: Slice) -> bool:
        nonlocal count
        count += 1
        return violated(replay.query, evaluate(tc, replay, s))

    s = concrete(cex)
    if not ok(s):
        raise CounterexampleError(
            f"SymCC counterexample for {replay.query} {replay.env} does not reproduce "
            "with the concrete evaluator"
        )
    n0 = len(s.entities)

    # 1. entities
    i = 0
    while i < len(s.entities):
        t = copy.deepcopy(s)
        del t.entities[i]
        if ok(t):
            s = t
        else:
            i += 1

    # 2. attributes and set elements (deepest first, so indices stay valid)
    for path, _ in sorted(_all_leaves(s), key=lambda p: len(p[0]), reverse=True):
        try:
            t = _edited(s, path, delete=True)
        except (KeyError, IndexError):
            continue
        if ok(t):
            s = t

    # 3. simpler values
    for path, v in _all_leaves(s):
        if path[0] == "context":
            dom = domains.get(("context", str(path[-1])))
        else:
            etype: str = s.entities[int(path[1])]["uid"]["type"]
            dom = domains.get((etype, str(path[-1])))
        for cand in _simpler(v, dom):
            t = _edited(s, path, cand)
            if ok(t):
                s = t
                break

    # 4. readable ids
    t = _rename(s)
    if ok(t):
        s = t

    results = evaluate(tc, replay, s)
    count += 1
    if not violated(replay.query, results):
        raise CounterexampleError("minimised counterexample no longer reproduces")
    return Minimised(slice=s, results=results, evaluations=count, dropped_entities=n0 - len(s.entities))


# --------------------------------------------------------------------------- report record


def record(cx_id: str, m: Minimised, kind: str | None = None) -> dict[str, Any]:
    """The audit report counterexample record (audit-report.schema.json $defs/counterexample)."""
    actual = m.results[0].decision
    if kind is None:
        kind = "wrongly-allowed" if actual is Decision.ALLOW else "wrongly-denied"
    return {
        "id": cx_id,
        "kind": kind,
        "request": m.slice.request(),
        "entities": m.slice.entities,
        "expected": "deny" if actual is Decision.ALLOW else "allow",
        "actual": actual.value,
        "determining_rules": list(m.results[0].determining_policies),
        "reproduce": f"authztools explain --bundle . --counterexample {cx_id}",
    }

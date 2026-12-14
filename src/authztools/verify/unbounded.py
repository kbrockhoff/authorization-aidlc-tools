"""Unbounded proofs of Dogwood rate, budget and prerequisite properties by
window-aggregate abstraction (authztools-oe9).

The bounded encoding (`bounded.py`) proves a property for traces up to k
events. Here every aggregate the decision or the property reads at the
current event (`count`/`sum` over a window ending now, and `formerly`, which
is `count >= 1`) becomes one integer unknown, related only by facts that
hold for **every** trace, of any length:

- if filter F1 implies F2 and window W1 <= W2 (both end at the current event),
  then agg(F1, W1) <= agg(F2, W2): counts always, sums when both filters force
  a non-negative weight (checked by SMT on one symbolic event);
- counts are >= 0, and so are sums over a non-negative filter;
- the current event is in every window: if it satisfies F, count >= 1 and
  sum >= its weight.

The decision at the current event is encoded as in `bounded.py` (Cedar
conditions free), over these unknowns. A violation is only checked at an
allowed request of the property's action (sound for rate and budget, as in
`bounded.Encoding.violation`). UNSAT proves the property for every session
trace; SAT means the abstraction is too coarse (never a refutation), and the
bounded check is the fallback.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from authztools.lint.dogwood.temporal import (
    And,
    Comparison,
    Count,
    Exists,
    Formerly,
    Lit,
    Not,
    Predicate,
    Sum,
    Tp,
)
from authztools.toolchain import Toolchain
from authztools.verify.bounded import (
    KINDS,
    UNITS,
    BoundedError,
    Event,
    Property,
    ReplaySetup,
    Rule,
    _and,  # pyright: ignore[reportPrivateUsage]
    _int,  # pyright: ignore[reportPrivateUsage]
    _not,  # pyright: ignore[reportPrivateUsage]
    _or,  # pyright: ignore[reportPrivateUsage]
    build,
    confirm,
    prove,
)

EV = "e"  # the symbolic event for filter implication checks


@dataclass(frozen=True)
class Filter:
    """An event-local condition: an event of `action`/`kind`, field constraints,
    and optionally `allowed` (an allowed request)."""

    action: str
    kind: str
    conds: tuple[str, ...]  # SMT over the event placeholders {kind} {act} {f:<field>}
    allowed: bool = False


@dataclass(frozen=True)
class Agg:
    op: str  # count | sum
    filter: Filter
    window: int
    weight: str | None = None  # sum: the field summed


@dataclass
class Abstraction:
    rules: list[Rule]
    actions: list[str]
    fields: list[str]
    aggs: list[Agg] = field(default_factory=list[Agg])

    def agg(self, a: Agg) -> str:
        if a not in self.aggs:
            self.aggs.append(a)
        return f"agg_{self.aggs.index(a)}"

    # the current event
    def cur(self, what: str, f: str | None = None) -> str:
        return {"kind": "cur_kind", "act": "cur_act"}.get(what) or f"cur_f_{self.fields.index(str(f))}"

    def code(self, action: str) -> int:
        if action not in self.actions:
            raise BoundedError(f"unknown action {action}")
        return self.actions.index(action)

    # event-local filters (placeholders filled per event)
    def filter_of(self, parts: Sequence[Any], binds: dict[str, str]) -> Filter:
        """`P && comparisons` with P a predicate; `binds` maps binder vars to field paths."""
        preds = [p for p in parts if isinstance(p, Predicate)]
        if len(preds) != 1:
            raise BoundedError("a windowed condition must name exactly one event predicate")
        p = preds[0]
        if p.kind not in KINDS:
            raise BoundedError(f"event kind {p.kind!r} is outside the profile")
        conds: list[str] = []
        for path, term in p.args:
            if path not in self.fields:
                raise BoundedError(f"predicate field {path} is not an Int input field")
            if isinstance(term, Lit) and term.kind == "ident" and str(term.value) in binds:
                continue  # binds the variable to this field
            conds.append(f"(= {{f:{path}}} {self.local_term(term, binds)})")
        for q in parts:
            if isinstance(q, Comparison):
                a, b = self.local_term(q.left, binds), self.local_term(q.right, binds)
                conds.append(
                    {"==": f"(= {a} {b})", "!=": f"(not (= {a} {b}))"}.get(q.op, f"({q.op} {a} {b})")
                )
            elif not isinstance(q, Predicate | Tp):
                raise BoundedError(f"{type(q).__name__} inside a window is outside the unbounded profile")
        return Filter(p.action, p.kind, tuple(conds))

    def local_term(self, t: Any, binds: dict[str, str]) -> str:
        if isinstance(t, Lit) and t.kind == "int":
            return _int(int(str(t.value)))
        if isinstance(t, Lit) and t.kind == "ident" and str(t.value) in binds:
            return f"{{f:{binds[str(t.value)]}}}"
        raise BoundedError(f"term {t!r:.80} is outside the unbounded profile")

    def at(self, f: Filter, kind: str, act: str, fld: dict[str, str], allowed: str) -> str:
        body = [f"(= {kind} {KINDS[f.kind]})", f"(= {act} {self.code(f.action)})"]
        for cond in f.conds:
            filled = cond
            for name, var in fld.items():
                filled = filled.replace(f"{{f:{name}}}", var)
            body.append(filled)
        if f.allowed:
            body.append(allowed)
        return _and(body)

    # conditions at the current event
    def cond(self, c: Any, env: dict[str, str]) -> str:
        match c:
            case And(parts=ps):
                return _and([self.cond(p, env) for p in ps])
            case Not(inner=x):
                return _not(self.cond(x, env))
            case Formerly(window=w, body=b):
                parts = list(b.parts) if isinstance(b, And) else [b]
                return f"(>= {self.agg(Agg('count', self.filter_of(parts, {}), self.window(w)))} 1)"
            case Comparison(op=op, left=lft, right=rgt):
                a, b = self.term(lft, env), self.term(rgt, env)
                return {"==": f"(= {a} {b})", "!=": f"(not (= {a} {b}))"}.get(op, f"({op} {a} {b})")
            case Exists(binder=bd, body=body):
                parts = list(body.parts) if isinstance(body, And) else [body]
                for p in parts:
                    if isinstance(p, Comparison) and p.op == "==":
                        for agg, v in ((p.left, p.right), (p.right, p.left)):
                            if isinstance(agg, Count | Sum) and isinstance(v, Lit) and v.value == bd.name:
                                inner = {**env, bd.name: self.term(agg, env)}
                                return _and([self.cond(q, inner) for q in parts if q is not p])
                raise BoundedError("exists is only encoded as `agg == n && ...`")
            case _:
                raise BoundedError(f"{type(c).__name__} is outside the unbounded profile")

    @staticmethod
    def window(w: Any) -> int:
        if w.amount is None or w.unit not in UNITS:
            raise BoundedError("window parameters are outside the profile")
        return int(w.amount) * UNITS[w.unit]

    def term(self, t: Any, env: dict[str, str]) -> str:
        match t:
            case Lit(kind="int", value=v):
                return _int(int(str(v)))
            case Lit(kind="ident", value=v) if str(v) in env:
                return env[str(v)]
            case Count(where=Formerly(window=w, body=b)):
                return self.agg(Agg("count", self.windowed(b, {}), self.window(w)))
            case Sum(var=v, where=Formerly(window=w, body=b)):
                fp = next((p for p, tm in _args(b) if isinstance(tm, Lit) and tm.value == v), None)
                if fp is None:
                    raise BoundedError(f"sum variable {v} is not bound to a predicate field")
                return self.agg(Agg("sum", self.windowed(b, {v: fp}), self.window(w), fp))
            case _:
                raise BoundedError(f"term {t!r:.80} is outside the unbounded profile")

    def windowed(self, body: Any, binds: dict[str, str]) -> Filter:
        """The body of an aggregate's past operator: `P && ... && tp(t)` (tp inside, DW-TP-1 clean)."""
        parts = list(body.parts) if isinstance(body, And) else [body]
        if sum(isinstance(p, Tp) for p in parts) != 1:
            raise BoundedError("an aggregate's past operator must contain exactly one tp(t) (lint DW-TP-1)")
        return self.filter_of(parts, binds)


def _args(body: Any) -> list[tuple[str, Any]]:
    parts = list(body.parts) if isinstance(body, And) else [body]
    return [a for p in parts if isinstance(p, Predicate) for a in p.args]


# --------------------------------------------------------------------------- the query


@dataclass(frozen=True)
class UnboundedResult:
    property: str
    status: str  # proved | unknown (abstraction too coarse; never a refutation)
    seconds: float
    axioms: int


def _event_decls(ab: Abstraction, prefix: str) -> tuple[list[str], dict[str, str]]:
    decls = [f"(declare-const {prefix}_kind Int)", f"(declare-const {prefix}_act Int)",
             f"(declare-const {prefix}_allowed Bool)",
             f"(assert (=> {prefix}_allowed (= {prefix}_kind 0)))"]  # fmt: skip
    fld: dict[str, str] = {}
    for n, f in enumerate(ab.fields):
        decls.append(f"(declare-const {prefix}_f{n} Int)")
        fld[f] = f"{prefix}_f{n}"
    return decls, fld


class OutOfTime(Exception):
    """The property's solver budget is spent."""


@dataclass(frozen=True)
class Deadline:
    at: float  # time.monotonic() seconds

    @classmethod
    def after(cls, ms: int) -> Deadline:
        return cls(time.monotonic() + ms / 1000)

    def remaining_ms(self) -> int:
        """Milliseconds left for the next solver call; OutOfTime when none are."""
        left = int((self.at - time.monotonic()) * 1000)
        if left <= 0:
            raise OutOfTime
        return left


def _valid(tc: Toolchain, ab: Abstraction, hyp: str, concl: str, deadline: Deadline) -> bool:
    """`hyp => concl` for every single event (one cvc5 call)."""
    decls, _ = _event_decls(ab, EV)
    query = "\n".join(["(set-logic ALL)", *decls, f"(assert (and {hyp} (not {concl})))"])
    r = tc.cvc5.check(query, timeout_ms=deadline.remaining_ms())
    if r.status == "unknown":
        return False
    return r.status == "unsat"


def _ev(ab: Abstraction, f: Filter) -> str:
    _, fld = _event_decls(ab, EV)
    return ab.at(f, f"{EV}_kind", f"{EV}_act", fld, f"{EV}_allowed")


def _nonneg(tc: Toolchain, ab: Abstraction, a: Agg, deadline: Deadline) -> bool:
    if a.op == "count":
        return True
    _, fld = _event_decls(ab, EV)
    return _valid(tc, ab, _ev(ab, a.filter), f"(>= {fld[str(a.weight)]} 0)", deadline)


def prove_unbounded(
    tc: Toolchain,
    rules: list[Rule],
    prop: Property,
    timeout_ms: int = 60_000,
    deadline: Deadline | None = None,
) -> UnboundedResult:
    """Proved for every trace, or unknown (the abstraction is too coarse, or time ran out)."""
    deadline = deadline or Deadline.after(timeout_ms)
    start = time.monotonic()
    try:
        return _prove_unbounded(tc, rules, prop, deadline)
    except OutOfTime:
        return UnboundedResult(prop.id, "unknown", time.monotonic() - start, 0)


def _prove_unbounded(tc: Toolchain, rules: list[Rule], prop: Property, deadline: Deadline) -> UnboundedResult:
    enc = build(rules, 1, [prop])
    ab = Abstraction(list(rules), enc.actions, enc.fields)
    cur_fld = {f: f"cur_f{n}" for n, f in enumerate(ab.fields)}
    lines = ["(set-logic ALL)", "(declare-const cur_kind Int)", "(declare-const cur_act Int)"]
    lines += [f"(declare-const {v} Int)" for v in cur_fld.values()]
    lines += ["(assert (= cur_kind 0))", f"(assert (= cur_act {ab.code(prop.action)}))"]
    decision: list[str] = []  # emitted after the aggregates are known and declared

    # the decision at the current request
    permits: list[str] = []
    forbids: list[str] = []
    for r in rules:
        scope = "true" if r.actions is None else _or([f"(= cur_act {ab.code(a)})" for a in sorted(r.actions)])
        parts = [scope]
        if r.cedar:
            decision.append(f"(declare-const cedar_{r.position} Bool)")
            parts.append(f"cedar_{r.position}")
        for kw, c in r.temporal:
            x = ab.cond(c, {})
            parts.append(x if kw == "when" else _not(x))
        (permits if r.effect == "permit" else forbids).append(_and(parts))
    allowed = _and([_or(permits), _not(_or(forbids))])

    # the property's aggregate (allowed requests of its action)
    own = Filter(prop.action, "request", (), allowed=True)
    if prop.kind == "rate":
        violation = f"(> {ab.agg(Agg('count', own, prop.window))} {prop.max})"
    elif prop.kind == "budget" and prop.field:
        f = Filter(prop.action, "request", (f"(>= {{f:{prop.field}}} 0)",), allowed=True)
        total = ab.agg(Agg("sum", f, prop.window, prop.field))
        violation = f"(and (>= {cur_fld[prop.field]} 0) (> {total} {prop.max}))"
    elif prop.kind == "prerequisite" and prop.requires:
        ra, rk = prop.requires
        req = Filter(ra, rk, ())
        # strictly earlier events: the current one is not its own prerequisite (as in bounded.py)
        cur_req = ab.at(req, "cur_kind", "cur_act", cur_fld, "true")
        violation = f"(< (- {ab.agg(Agg('count', req, prop.window))} (ite {cur_req} 1 0)) 1)"
    else:
        raise BoundedError(f"property {prop.id}: incomplete {prop.kind} property")

    # axioms over the aggregates (every one is true of every trace)
    lines += [f"(declare-const agg_{n} Int)" for n in range(len(ab.aggs))]
    lines += [*decision, f"(define-fun allowed () Bool {allowed})"]
    axioms: list[str] = []
    nonneg = [_nonneg(tc, ab, a, deadline) for a in ab.aggs]
    for n, a in enumerate(ab.aggs):
        cur_in = ab.at(a.filter, "cur_kind", "cur_act", cur_fld, "allowed")
        if a.op == "count":
            axioms += [f"(>= agg_{n} 0)", f"(=> {cur_in} (>= agg_{n} 1))"]
        elif nonneg[n]:
            axioms += [f"(>= agg_{n} 0)", f"(=> {cur_in} (>= agg_{n} {cur_fld[str(a.weight)]}))"]
    for n, a in enumerate(ab.aggs):
        for m, b in enumerate(ab.aggs):
            if n == m or a.op != b.op or a.window > b.window or a.weight != b.weight:
                continue
            if a.op == "sum" and not (nonneg[n] and nonneg[m]):
                continue
            if _valid(tc, ab, _ev(ab, a.filter), _ev(ab, b.filter), deadline):
                axioms.append(f"(<= agg_{n} agg_{m})")
    lines += [f"(assert {x})" for x in axioms]
    lines.append(f"(assert (and allowed {violation}))")
    r = tc.cvc5.check("\n".join(lines), timeout_ms=deadline.remaining_ms())
    return UnboundedResult(prop.id, "proved" if r.status == "unsat" else "unknown", r.seconds, len(axioms))


# --------------------------------------------------------------------------- combined check


@dataclass(frozen=True)
class TraceResult:
    """A trace property: proved for every trace (unbounded), proved up to k events
    (bounded), refuted (with the bounded counterexample), or unknown."""

    property: Property
    status: str  # proved | refuted | unknown
    scope: str  # unbounded | bounded
    k: int
    seconds: float
    queries: int
    trace: tuple[Event, ...] = ()
    confirmed: bool | None = None  # refuted: replay reproduced the violation (None: no replay setup)


def check_property(
    tc: Toolchain,
    rules: list[Rule],
    prop: Property,
    k: int,
    replay_setup: ReplaySetup | None = None,
    timeout_ms: int = 110_000,
    proved_text: str | None = None,
) -> TraceResult:
    """The window abstraction first (any trace length); if it cannot decide, the bounded
    encoding. `timeout_ms` is the whole property's solver budget. Refutations are confirmed by
    replay only when `proved_text` is given and the replay policy is its tag-to-attribute rewrite."""
    deadline = Deadline.after(timeout_ms)
    start = time.monotonic()
    try:
        u = prove_unbounded(tc, rules, prop, deadline=deadline)
    except BoundedError:  # outside the abstraction's profile: the bounded encoding may still model it
        u = UnboundedResult(prop.id, "unknown", 0.0, 0)
    if u.status == "proved":
        return TraceResult(prop, "proved", "unbounded", 0, u.seconds, 1)
    try:
        b = prove(tc, rules, prop, k, timeout_ms=deadline.remaining_ms())
    except OutOfTime:
        return TraceResult(prop, "unknown", "bounded", k, time.monotonic() - start, 1)
    confirmed = None
    if b.status == "refuted" and replay_setup is not None and proved_text is not None:
        confirmed = confirm(tc, proved_text, replay_setup, prop, b.trace)
    return TraceResult(prop, b.status, "bounded", k, u.seconds + b.seconds, 2, b.trace, confirmed)

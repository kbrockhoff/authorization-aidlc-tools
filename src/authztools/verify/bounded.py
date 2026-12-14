"""Bounded-trace verification of Dogwood temporal properties (authztools-0p7, prototype).

SymCC treats each lowered temporal slot as a free boolean, so trace-level
properties ("at most 3 refunds in any 5 minutes") reach only *tested*
assurance through `dogwood replay`. This module encodes one session's event
trace of up to K events in SMT (cvc5) and proves such properties for every
trace of that length.

Trace model (one session: AgentCore scopes history to the session id):
  event i < K: active_i (the trace is a prefix), time_i (non-decreasing,
  seconds), kind_i (request | response), act_i (action), and one Int per
  `input.<field>` that a predicate mentions. Timepoints are events, not
  distinct timestamps (measured: a same-timestamp burst counts per event).
  A response follows an earlier allowed request of the same action.

Semantics (measured against `dogwood replay`, see tests):
  `formerly within W C` at i = some j <= i with time_i - time_j <= W
  (inclusive, the current event counts) where C holds at j;
  `count for (t: Timepoint). where C` = the number of j <= i for which C holds
  with `tp(t)` true exactly at j; `sum v for (v: Long), (t: Timepoint)` the same,
  adding the value bound to v; `exists (n: Long). agg == n && ...` substitutes.
  Only the restricted profile is encoded: `tp(t)` inside the past operator
  (lint DW-TP-1 clean); `since`, `previous`, macros, guardrails are refused.

Decision of a request: some permit in scope whose temporal clauses hold and
whose Cedar part holds, and no such forbid. The Cedar (non-temporal) part of
a rule is a free boolean per event: more permits and fewer forbids than the
real policy, so a proved upper bound (rate, budget) holds for the real
policy, while a refutation may be spurious and is replayed with
`dogwood replay` before it is reported as confirmed.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import tempfile
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from authztools.lint.dogwood.source import parse_source
from authztools.lint.dogwood.temporal import (
    And,
    Arith,
    Comparison,
    Count,
    Exists,
    Formerly,
    Lit,
    Not,
    Predicate,
    Sum,
    Tp,
    parse_condition,
    walk,
)
from authztools.toolchain import Toolchain

UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
KINDS = {"request": 0, "response": 1}
PAST = "<inside a past operator>"  # environment flag: tp() is scoped by a past operator
_ACTION = re.compile(r"[A-Za-z_][\w:]*::\"[^\"]*\"")


class BoundedError(ValueError):
    """The policy or property is outside the encodable profile."""


# --------------------------------------------------------------------------- policy model


@dataclass(frozen=True)
class Rule:
    id: str
    position: int  # source position (Dogwood's rule index)
    effect: str
    actions: frozenset[str] | None  # None: every action
    cedar: bool  # has a non-temporal Cedar condition (abstracted as a free boolean)
    temporal: tuple[tuple[str, Any], ...]  # (when | unless, condition)


def _scope_parts(head: str, pid: str) -> list[str]:
    """The three comma-separated parts of `permit (principal, action, resource)`."""
    m = re.search(r"\b(?:permit|forbid)\s*\(", head)  # after the annotations, which have parentheses too
    i = m.end() - 1 if m else -1
    depth, j = 0, i
    for j in range(i, len(head)):
        depth += {"(": 1, ")": -1, "[": 1, "]": -1}.get(head[j], 0)
        if depth == 0:
            break
    parts: list[str] = []
    cur, d = "", 0
    for ch in head[i + 1 : j]:
        d += {"(": 1, ")": -1, "[": 1, "]": -1}.get(ch, 0)
        if ch == "," and d == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    parts.append(cur.strip())
    if i < 0 or len(parts) != 3:
        raise BoundedError(f"{pid}: cannot read the policy scope")
    return parts


def _scope(head: str, pid: str, effect: str) -> tuple[frozenset[str] | None, bool]:
    """(actions the rule can match, whether its scope adds a condition the encoding leaves free).

    A constrained principal or resource becomes a free Cedar condition (sound both ways: a
    permit may apply, a forbid may not). `action in [...]` needs the action hierarchy, which
    the encoding does not model: a permit is widened to every action, a forbid is narrowed to
    the names listed (its members may then be allowed) - both over-approximate access.
    """
    principal, action, resource = (" ".join(x.split()) for x in _scope_parts(head, pid))
    free = principal != "principal" or resource != "resource"
    for part, var in ((principal, "principal"), (resource, "resource")):
        if not part.startswith(var):
            raise BoundedError(f"{pid}: unrecognised {var} scope {part!r}")
    if action == "action":
        return None, free
    m = re.fullmatch(r"action\s*==\s*(" + _ACTION.pattern + r")", action)
    if m:
        return frozenset([m.group(1)]), free
    m = re.fullmatch(r"action\s+in\s+(\[.*\]|" + _ACTION.pattern + r")", action)
    if m:
        names = frozenset(_ACTION.findall(m.group(1)))
        if not names:
            raise BoundedError(f"{pid}: unrecognised action scope {action!r}")
        return (None, True) if effect == "permit" else (names, free)
    raise BoundedError(f"{pid}: unrecognised action scope {action!r}")


def load_rules(text: str) -> list[Rule]:
    src = parse_source(text)
    if src.macros:
        raise BoundedError("macros are outside the bounded-trace profile")
    rules: list[Rule] = []
    for n, p in enumerate(src.policies):
        head_end = p.clauses[0].offset if p.clauses else text.index(";", p.offset)
        actions, cedar = _scope(text[p.offset : head_end], p.id, p.effect)
        temporal: list[tuple[str, Any]] = []
        never = False
        for c in p.clauses:
            if c.tag == "guardrails":
                raise BoundedError(f"{p.id}: guardrails are outside the bounded-trace profile")
            if c.tag == "temporal":
                temporal.append((c.keyword, parse_condition(c.body)))
                continue
            body = " ".join(c.body.split())
            if body in ("true", "false"):  # `when {true}`/`unless {false}` hold; the others never do
                never |= (body == "true") == (c.keyword == "unless")
            else:
                cedar = True
        if not never:  # a rule that can never apply decides nothing
            rules.append(Rule(p.id, n, p.effect, actions, cedar, tuple(temporal)))
    return rules


# --------------------------------------------------------------------------- properties


@dataclass(frozen=True)
class Property:
    """A trace property checked at every event, over *allowed* requests of `action`.

    - `rate`: at most `max` allowed requests in any `window`;
    - `budget`: the allowed requests' non-negative `field` values in any `window` total at most `max`;
    - `prerequisite`: every allowed request has a `requires` event (`action`, `kind`) at most
      `window` before it.
    """

    id: str
    kind: str
    action: str
    window: int  # seconds
    max: int = 0
    field: str | None = None
    requires: tuple[str, str] | None = None  # (action, request | response)


def window_seconds(text: str) -> int:
    m = re.fullmatch(r"(\d+)\s*([smhd])", text.strip())
    if m is None:
        raise BoundedError(f"window {text!r} is not <n>s|m|h|d")
    return int(m.group(1)) * UNITS[m.group(2)]


def load_properties(doc: dict[str, Any]) -> list[Property]:
    out: list[Property] = []
    for raw in doc.get("properties", []):
        d: dict[str, Any] = dict(raw)
        kind = str(d.get("kind"))
        if kind not in ("rate", "budget", "prerequisite"):
            raise BoundedError(f"property {d.get('id')}: kind must be rate, budget or prerequisite")
        req = d.get("requires")
        out.append(
            Property(
                id=str(d["id"]),
                kind=kind,
                action=str(d["action"]),
                window=window_seconds(str(d["window"])),
                max=int(d.get("max", 0)),
                field=None if d.get("field") is None else str(d["field"]),
                requires=None if req is None else (str(req["action"]), str(req.get("kind", "response"))),
            )
        )
        if kind == "budget" and out[-1].field is None:
            raise BoundedError(f"property {d['id']}: a budget needs `field`")
        if kind == "prerequisite" and out[-1].requires is None:
            raise BoundedError(f"property {d['id']}: a prerequisite needs `requires`")
    return out


# --------------------------------------------------------------------------- SMT encoding


def _int(n: int) -> str:
    return str(n) if n >= 0 else f"(- {-n})"


def _and(xs: Sequence[str]) -> str:
    xs = [x for x in xs if x != "true"]
    if "false" in xs:
        return "false"
    return "true" if not xs else xs[0] if len(xs) == 1 else f"(and {' '.join(xs)})"


def _or(xs: Sequence[str]) -> str:
    xs = [x for x in xs if x != "false"]
    if "true" in xs:
        return "true"
    return "false" if not xs else xs[0] if len(xs) == 1 else f"(or {' '.join(xs)})"


def _not(x: str) -> str:
    return {"true": "false", "false": "true"}.get(x, f"(not {x})")


def _sum(xs: Sequence[str]) -> str:
    xs = [x for x in xs if x != "0"]
    return "0" if not xs else xs[0] if len(xs) == 1 else f"(+ {' '.join(xs)})"


@dataclass
class Encoding:
    """The SMT encoding of one bounded trace for a rule set."""

    rules: list[Rule]
    k: int
    actions: list[str]
    fields: list[str]
    defs: list[str] = field(default_factory=list[str])

    @staticmethod
    def name(field_path: str) -> str:
        return "f_" + re.sub(r"\W", "_", field_path)

    # variables
    def active(self, i: int) -> str:
        return f"active_{i}"

    def time(self, i: int) -> str:
        return f"time_{i}"

    def kind(self, i: int) -> str:
        return f"kind_{i}"

    def act(self, i: int) -> str:
        return f"act_{i}"

    def fld(self, f: str, i: int) -> str:
        return f"{self.name(f)}_{i}"

    def cedar(self, r: Rule, i: int) -> str:
        return f"cedar_{r.position}_{i}"

    def code(self, action: str) -> int:
        if action not in self.actions:
            raise BoundedError(f"unknown action {action}")
        return self.actions.index(action)

    def declarations(self) -> list[str]:
        out = ["(set-logic ALL)"]
        for i in range(self.k):
            out += [
                f"(declare-const {self.active(i)} Bool)",
                f"(declare-const {self.time(i)} Int)",
                f"(declare-const {self.kind(i)} Int)",
                f"(declare-const {self.act(i)} Int)",
            ]
            out += [f"(declare-const {self.fld(f, i)} Int)" for f in self.fields]
            out += [f"(declare-const {self.cedar(r, i)} Bool)" for r in self.rules if r.cedar]
            out += [
                f"(assert (and (>= {self.time(i)} 0) (<= 0 {self.kind(i)} 1) "
                f"(<= 0 {self.act(i)} {len(self.actions) - 1})))"
            ]
            if i > 0:
                out.append(f"(assert (=> {self.active(i)} {self.active(i - 1)}))")
                out.append(f"(assert (<= {self.time(i - 1)} {self.time(i)}))")
        return out

    # conditions
    def at_event(self, i: int, action: str, kind: str) -> str:
        return _and(
            [self.active(i), f"(= {self.kind(i)} {KINDS[kind]})", f"(= {self.act(i)} {self.code(action)})"]
        )

    def within(self, i: int, j: int, w: int) -> str:
        return f"(<= (- {self.time(i)} {self.time(j)}) {w})"

    def cond(self, c: Any, i: int, env: dict[str, Any]) -> str:
        match c:
            case And(parts=ps):
                return _and([self.cond(p, i, env) for p in ps])
            case Not(inner=x):
                return _not(self.cond(x, i, env))
            case Formerly(window=w, body=b):
                if w.amount is None or w.unit not in UNITS:
                    raise BoundedError("window parameters are outside the profile")
                ws = w.amount * UNITS[w.unit]
                inner = {**env, PAST: True}
                candidates = range(i + 1)
                tps = [t.var for t in (b.parts if isinstance(b, And) else (b,)) if isinstance(t, Tp)]
                bound: Any = env.get(tps[0]) if tps else None
                if isinstance(bound, tuple) and cast("tuple[str, int]", bound)[0] == "pos":
                    j = cast("tuple[str, int]", bound)[1]  # `tp(t)` is a conjunct: only that event can match
                    candidates = range(j, j + 1) if j <= i else range(0)
                return _or(
                    [
                        _and([self.active(j), self.within(i, j, ws), self.cond(b, j, inner)])
                        for j in candidates
                    ]
                )
            case Tp(var=v):
                if env.get(v) is None:
                    raise BoundedError(f"tp({v}) outside a count or sum over {v}")
                if not env.get(PAST):  # lint DW-TP-1: Dogwood gives this a different meaning
                    raise BoundedError(f"tp({v}) outside the past operator of its aggregate (lint DW-TP-1)")
                return "true" if env[v] == ("pos", i) else "false"
            case Predicate(action=a, kind=k, args=args):
                if k not in KINDS:
                    raise BoundedError(f"event kind {k!r} is outside the profile")
                parts = [self.at_event(i, a, k)]
                for path, term in args:
                    if path not in self.fields:
                        raise BoundedError(f"predicate field {path} is not an Int input field")
                    parts.append(f"(= {self.fld(path, i)} {self.term(term, i, env)})")
                return _and(parts)
            case Comparison(op=op, left=lft, right=rgt):
                a, b = self.term(lft, i, env), self.term(rgt, i, env)
                return {"==": f"(= {a} {b})", "!=": f"(not (= {a} {b}))"}.get(op, f"({op} {a} {b})")
            case Exists(binder=bd, body=body):
                return self.exists(bd.name, body, i, env)
            case _:
                raise BoundedError(f"{type(c).__name__} is outside the bounded-trace profile")

    def exists(self, var: str, body: Any, i: int, env: dict[str, Any]) -> str:
        """`exists (n). agg == n && ...`: n is the aggregate's value."""
        parts = list(body.parts) if isinstance(body, And) else [body]
        for p in parts:
            if isinstance(p, Comparison) and p.op == "==":
                for agg, v in ((p.left, p.right), (p.right, p.left)):
                    if isinstance(agg, Count | Sum) and isinstance(v, Lit) and v.value == var:
                        inner = {**env, var: ("int", self.term(agg, i, env))}
                        return _and([self.cond(q, i, inner) for q in parts if q is not p])
        raise BoundedError("exists is only encoded as `agg == n && ...`")

    def term(self, t: Any, i: int, env: dict[str, Any]) -> str:
        match t:
            case Lit(kind="int", value=v):
                return _int(int(str(v)))
            case Lit(kind="ident", value=v) if isinstance(env.get(str(v)), tuple) and env[str(v)][0] == "int":
                return str(env[str(v)][1])
            case Arith(op=op, left=lft, right=rgt) if op in ("+", "-", "*"):
                return f"({op} {self.term(lft, i, env)} {self.term(rgt, i, env)})"
            case Count(binders=bs, where=w):
                tv = self._timepoint(bs, ())
                return _sum(
                    [
                        f"(ite {self.cond(w, i, {**env, tv: ('pos', j), PAST: False})} 1 0)"
                        for j in range(i + 1)
                    ]
                )
            case Sum(var=v, binders=bs, where=w):
                tv = self._timepoint(bs, (v,))
                fp = self._bound_field(w, v)
                terms: list[str] = []
                for j in range(i + 1):
                    val = self.fld(fp, j)
                    inner = {**env, tv: ("pos", j), v: ("int", val), PAST: False}
                    terms.append(f"(ite {self.cond(w, i, inner)} {val} 0)")
                return _sum(terms)
            case _:
                raise BoundedError(f"term {t!r:.80} is outside the bounded-trace profile")

    @staticmethod
    def _timepoint(binders: Sequence[Any], values: Sequence[str]) -> str:
        tps = [b.name for b in binders if b.type == "Timepoint"]
        others = [b.name for b in binders if b.type != "Timepoint"]
        if len(tps) != 1 or sorted(others) != sorted(values):
            raise BoundedError("aggregates need exactly one Timepoint binder (and the summed Long)")
        return tps[0]

    @staticmethod
    def _bound_field(where: Any, var: str) -> str:
        for n in walk(where):
            if isinstance(n, Predicate):
                for path, term in n.args:
                    if isinstance(term, Lit) and term.value == var:
                        return path
        raise BoundedError(f"sum variable {var} is not bound to a predicate field")

    # decisions
    def in_scope(self, r: Rule, i: int) -> str:
        if r.actions is None:
            return "true"
        return _or([f"(= {self.act(i)} {self.code(a)})" for a in sorted(r.actions)])

    def rule_holds(self, r: Rule, i: int) -> str:
        parts = [self.in_scope(r, i), self.cedar(r, i) if r.cedar else "true"]
        for kw, c in r.temporal:
            x = self.cond(c, i, {})
            parts.append(x if kw == "when" else _not(x))
        return _and(parts)

    def slot(self, r: Rule, n: int, i: int) -> str:
        """The value of temporal clause n of rule r at event i (for replay cross-checks)."""
        kw, c = r.temporal[n]
        del kw
        return self.cond(c, i, {})

    def define_allowed(self) -> None:
        for i in range(self.k):
            permits = [self.rule_holds(r, i) for r in self.rules if r.effect == "permit"]
            forbids = [self.rule_holds(r, i) for r in self.rules if r.effect == "forbid"]
            body = _and([self.active(i), f"(= {self.kind(i)} 0)", _or(permits), _not(_or(forbids))])
            self.defs.append(f"(define-fun allowed_{i} () Bool {body})")
        for j in range(self.k):  # a response follows an earlier allowed request of the same action
            earlier = [_and([f"allowed_{i}", f"(= {self.act(i)} {self.act(j)})"]) for i in range(j)]
            self.defs.append(f"(assert (=> (and {self.active(j)} (= {self.kind(j)} 1)) {_or(earlier)}))")

    def violation(self, p: Property, i: int) -> str:
        """The property fails in the window ending at event i.

        Rate and budget are checked only where i is itself an allowed request of the action:
        if the window ending at any event exceeds the bound, so does the window ending at the
        last allowed request in it (its window holds every earlier allowed event of the first
        window, and values are non-negative). This is equivalent and much easier to solve.
        """
        a = self.code(p.action)
        mine = [f"allowed_{j}" for j in range(i + 1)]
        here = _and([f"allowed_{i}", f"(= {self.act(i)} {a})"])
        if p.kind == "rate":
            hits = [
                f"(ite (and {mine[j]} (= {self.act(j)} {a}) {self.within(i, j, p.window)}) 1 0)"
                for j in range(i + 1)
            ]
            return _and([here, f"(> {_sum(hits)} {p.max})"])
        if p.kind == "budget" and p.field is not None:
            vals = [
                f"(ite (and {mine[j]} (= {self.act(j)} {a}) {self.within(i, j, p.window)} "
                f"(>= {self.fld(p.field, j)} 0)) {self.fld(p.field, j)} 0)"
                for j in range(i + 1)
            ]
            return _and([here, f"(>= {self.fld(p.field, i)} 0)", f"(> {_sum(vals)} {p.max})"])
        if p.requires is None:
            raise BoundedError(f"property {p.id}: incomplete {p.kind} property")
        ra, rk = p.requires
        before = [_and([self.at_event(j, ra, rk), self.within(i, j, p.window)]) for j in range(i)]
        return _and([f"allowed_{i}", f"(= {self.act(i)} {a})", _not(_or(before))])


def build(rules: list[Rule], k: int, props: Sequence[Property] = ()) -> Encoding:
    actions = sorted(
        {a for r in rules if r.actions for a in r.actions}
        | {n.action for r in rules for _, c in r.temporal for n in walk(c) if isinstance(n, Predicate)}
        | {p.action for p in props}
        | {p.requires[0] for p in props if p.requires}
    )
    fields = sorted(
        {
            path
            for r in rules
            for _, c in r.temporal
            for n in walk(c)
            if isinstance(n, Predicate)
            for path, _ in n.args
        }
        | {p.field for p in props if p.field}
    )
    return Encoding(rules, k, [*actions, "<other>"], fields)


# --------------------------------------------------------------------------- proving


@dataclass(frozen=True)
class Event:
    time: int
    kind: str
    action: str
    fields: dict[str, int]
    allowed: bool | None  # requests: the model's decision


@dataclass(frozen=True)
class BoundedResult:
    property: str
    k: int
    status: str  # proved | refuted | unknown
    seconds: float
    trace: tuple[Event, ...] = ()  # the counterexample, when refuted


def _trace(enc: Encoding, model: dict[str, int | bool]) -> tuple[Event, ...]:
    out: list[Event] = []
    for i in range(enc.k):
        if not model.get(enc.active(i)):
            break
        kind = "request" if model[enc.kind(i)] == 0 else "response"
        out.append(
            Event(
                int(model[enc.time(i)]),
                kind,
                enc.actions[int(model[enc.act(i)])],
                {f: int(model[enc.fld(f, i)]) for f in enc.fields},
                bool(model.get(f"allowed_flag_{i}")) if kind == "request" else None,
            )
        )
    return tuple(out)


def prove(
    tc: Toolchain, rules: list[Rule], prop: Property, k: int, timeout_ms: int = 120_000
) -> BoundedResult:
    """Every trace of at most k events satisfies `prop` (unsat of its negation)."""
    enc = build(rules, k, [prop])
    enc.define_allowed()
    lines = [*enc.declarations(), *enc.defs]
    for i in range(k):  # expose decisions in the model
        lines += [f"(declare-const allowed_flag_{i} Bool)", f"(assert (= allowed_flag_{i} allowed_{i}))"]
    lines.append(f"(assert {_or([_and([enc.active(i), enc.violation(prop, i)]) for i in range(k)])})")
    r = tc.cvc5.check("\n".join(lines), timeout_ms=timeout_ms)
    if r.status == "unsat":
        return BoundedResult(prop.id, k, "proved", r.seconds)
    if r.status == "sat":
        return BoundedResult(prop.id, k, "refuted", r.seconds, _trace(enc, r.model))
    return BoundedResult(prop.id, k, "unknown", r.seconds)


def slot_values(tc: Toolchain, rules: list[Rule], trace: Sequence[Event]) -> dict[tuple[int, int, int], bool]:
    """Each temporal clause's value at each request of a concrete trace: (rule, clause, event) -> value."""
    enc = build(rules, len(trace))
    lines = enc.declarations()
    for i, e in enumerate(trace):
        lines += [
            f"(assert {enc.active(i)})",
            f"(assert (= {enc.time(i)} {_int(e.time)}))",
            f"(assert (= {enc.kind(i)} {KINDS[e.kind]}))",
            f"(assert (= {enc.act(i)} {enc.code(e.action)}))",
        ]
        lines += [f"(assert (= {enc.fld(f, i)} {_int(e.fields.get(f, 0))}))" for f in enc.fields]
    keys: list[tuple[int, int, int]] = []
    for r in enc.rules:
        for n in range(len(r.temporal)):
            for i, e in enumerate(trace):
                if e.kind == "request":
                    keys.append((r.position, n, i))
                    lines += [
                        f"(declare-const slot_{r.position}_{n}_{i} Bool)",
                        f"(assert (= slot_{r.position}_{n}_{i} {enc.slot(r, n, i)}))",
                    ]
    res = tc.cvc5.check("\n".join(lines))
    if res.status != "sat":
        raise BoundedError(f"concrete trace evaluation returned {res.status}")
    return {key: bool(res.model[f"slot_{key[0]}_{key[1]}_{key[2]}"]) for key in keys}


def requests(trace: Sequence[Event]) -> Iterator[tuple[int, Event]]:
    return ((i, e) for i, e in enumerate(trace) if e.kind == "request")


def load(path: Path) -> list[Rule]:
    return load_rules(path.read_text())


# --------------------------------------------------------------------------- replay cross-check


@dataclass(frozen=True)
class ReplaySetup:
    """How to render a trace for `dogwood replay` (traces carry entity attributes, not tags).

    `policies`/`schema`: the policy in attribute form for replay (the same temporal rules);
    `principal`: (entity type, id, attributes); `inputs`: per action, the input fields the
    encoding does not model (strings and ints).
    """

    policies: Path
    schema: Path
    principal: tuple[str, str, dict[str, str | int]]
    resource: tuple[str, str]
    inputs: dict[str, dict[str, str | int]] = field(default_factory=dict[str, dict[str, str | int]])

    def uid(self, kind: str) -> str:
        t, i = (self.principal[0], self.principal[1]) if kind == "principal" else self.resource
        return f"{t}::{json.dumps(i)}"


def _cedar_record(d: dict[str, str | int]) -> str:
    return "{ " + ", ".join(f"{k}: {json.dumps(v)}" for k, v in d.items()) + " }" if d else "{}"


def _input(e: Event, setup: ReplaySetup, fields: dict[str, set[str]]) -> dict[str, str | int]:
    own = sorted(f for f in fields.get(e.action, set()) if f.startswith("input."))
    return {**setup.inputs.get(e.action, {}), **{f.removeprefix("input."): e.fields.get(f, 0) for f in own}}


def action_fields(rules: Sequence[Rule], props: Sequence[Property] = ()) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for r in rules:
        for _, c in r.temporal:
            for n in walk(c):
                if isinstance(n, Predicate):
                    out.setdefault(n.action, set()).update(path for path, _ in n.args)
    for p in props:
        if p.field:
            out.setdefault(p.action, set()).add(p.field)
    return out


def to_log(trace: Sequence[Event], setup: ReplaySetup, fields: dict[str, set[str]]) -> str:
    """The trace as a `dogwood replay` .log (one session). A response answers the latest
    earlier request of its action."""
    puid, g = setup.uid("principal"), setup.uid("resource")
    pattrs = _cedar_record(setup.principal[2])
    lines: list[str] = []
    last: dict[str, str] = {}
    for i, e in enumerate(trace):
        inp = _cedar_record(_input(e, setup, fields))
        now = dt.datetime.fromtimestamp(e.time, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        scope = f"@{e.time} scope(principal: {puid}, resource: {g})"
        if e.kind == "request":
            rid = f"r{i}"
            if e.allowed is not False:  # a response answers an allowed request (as the encoding requires)
                last[e.action] = rid
            lines.append(
                f"{scope} entities({puid}: {pattrs}) request_context(input: {inp}, "
                f'system: {{ now: datetime("{now}") }}) {e.action}::request(input: {inp}, '
                f'callerPrincipal: {puid}, callerResource: {g}, requestId: "{rid}")'
            )
        else:
            rid = last.get(e.action, f"r{i}")
            lines.append(
                f"{scope} {e.action}::response(input: {inp}, callerPrincipal: {puid}, "
                f'callerResource: {g}, requestId: "{rid}")'
            )
    return "\n".join(lines) + "\n"


def replay(
    tc: Toolchain, setup: ReplaySetup, trace: Sequence[Event], fields: dict[str, set[str]]
) -> list[bool]:
    """Reference-evaluator decisions (allow = True) for the trace's requests, in order."""
    with tempfile.TemporaryDirectory(prefix="authztools-") as d:
        log = Path(d) / "trace.log"
        log.write_text(to_log(trace, setup, fields))
        verdicts = tc.dogwood.replay(setup.policies, setup.schema, log)
    n = sum(1 for e in trace if e.kind == "request")
    if len(verdicts) != n:
        raise BoundedError(f"replay returned {len(verdicts)} verdicts for {n} requests")
    bad = [v for v in verdicts if v.errors]
    if bad:  # a failed-closed denial is not a decision of the policy
        raise BoundedError(
            f"dogwood replay reported evaluation errors at request {bad[0].index}: {bad[0].errors}"
        )
    return [v.verdict == "allow" for v in verdicts]


def holds_on(prop: Property, trace: Sequence[Event], allowed: Sequence[bool]) -> bool:
    """The property, evaluated on a concrete trace with the given request decisions."""
    ok: dict[int, bool] = dict(zip([i for i, _ in requests(trace)], allowed, strict=True))
    for i, e in enumerate(trace):
        if not ok.get(i) or e.action != prop.action:
            continue
        win = [
            j
            for j in range(i + 1)
            if ok.get(j) and trace[j].action == prop.action and e.time - trace[j].time <= prop.window
        ]
        if prop.kind == "rate" and len(win) > prop.max:
            return False
        if (
            prop.kind == "budget"
            and prop.field
            and sum(max(trace[j].fields.get(prop.field, 0), 0) for j in win) > prop.max
        ):
            return False
        if prop.kind == "prerequisite" and prop.requires:
            ra, rk = prop.requires
            if not any(
                trace[j].action == ra and trace[j].kind == rk and e.time - trace[j].time <= prop.window
                for j in range(i)
            ):
                return False
    return True


def tags_to_attributes(text: str) -> str:
    """The one rewrite replay needs: traces carry entity attributes, not tags."""
    text = re.sub(r'principal\.hasTag\("(\w+)"\)', r"principal has \1", text)
    return re.sub(r'principal\.getTag\("(\w+)"\)', r"principal.\1", text)


def _normal(text: str) -> str:
    return " ".join(re.sub(r"//[^\n]*", "", text).split())


def replay_equivalent(proved_text: str, replay_policies: Path) -> bool:
    """The replay policy is exactly the proved policy after `tags_to_attributes`."""
    return _normal(tags_to_attributes(proved_text)) == _normal(replay_policies.read_text())


def confirm(
    tc: Toolchain, proved_text: str, setup: ReplaySetup, prop: Property, trace: Sequence[Event]
) -> bool | None:
    """True when the reference evaluator's own decisions violate the property; None when the
    replay policy is not the tag-to-attribute rewrite of the proved one (no evidence)."""
    if not replay_equivalent(proved_text, setup.policies):
        return None
    rules = load_rules(proved_text)
    return not holds_on(prop, trace, replay(tc, setup, trace, action_fields(rules, [prop])))


def agreement(
    tc: Toolchain, rules: Sequence[Rule], setup: ReplaySetup, trace: Sequence[Event]
) -> list[tuple[int, bool, bool]]:
    """Requests where the encoding disagrees with `dogwood replay`: (event, replay, encoding).

    The encoding's slot values decide Dogwood's own lowered Cedar (`cedar authorize`), so
    any disagreement is in the temporal semantics, not in the Cedar part.
    """
    fields = action_fields(rules)
    ref = replay(tc, setup, trace, fields)
    slots = slot_values(tc, list(rules), trace)
    low = tc.dogwood.lower(setup.policies, setup.schema)
    out: list[tuple[int, bool, bool]] = []
    with tempfile.TemporaryDirectory(prefix="authztools-") as d:
        pol, ents = Path(d) / "lowered.cedar", Path(d) / "entities.json"
        pol.write_text(low.cedar_policies)
        ptype, pid, pattrs = setup.principal
        ents.write_text(
            json.dumps(
                [
                    {"uid": {"type": ptype, "id": pid}, "attrs": pattrs, "parents": []},
                    {"uid": {"type": setup.resource[0], "id": setup.resource[1]}, "attrs": {}, "parents": []},
                ]
            )
        )
        for (i, e), want in zip(requests(trace), ref, strict=True):
            ctx: dict[str, Any] = {"input": _input(e, setup, fields)}
            ctx |= {
                f"policy_{r.position}__temporal_{n}": slots[(r.position, n, i)]
                for r in rules
                for n in range(len(r.temporal))
            }
            got = tc.cedar.authorize(pol, ents, setup.uid("principal"), e.action, setup.uid("resource"), ctx)
            if (got.decision.value == "allow") != want:
                out.append((i, want, got.decision.value == "allow"))
    return out


@dataclass(frozen=True)
class BoundedConfig:
    k: int
    properties: tuple[Property, ...]
    replay: ReplaySetup | None


def load_config(path: Path) -> BoundedConfig:
    """`k`, `properties`, and an optional `replay` section to confirm refutations.
    Paths are relative to the file."""
    import yaml  # noqa: PLC0415

    d: dict[str, Any] = dict(yaml.safe_load(path.read_text()) or {})
    r = d.get("replay")
    setup = None
    if r is not None:
        p, res = dict(r["principal"]), dict(r["resource"])
        setup = ReplaySetup(
            path.parent / str(r["policies"]),
            path.parent / str(r["schema"]),
            (str(p["type"]), str(p["id"]), dict(p.get("attributes") or {})),
            (str(res["type"]), str(res["id"])),
            {str(a): dict(v) for a, v in dict(r.get("inputs") or {}).items()},
        )
    return BoundedConfig(int(d.get("k", 8)), tuple(load_properties(d)), setup)

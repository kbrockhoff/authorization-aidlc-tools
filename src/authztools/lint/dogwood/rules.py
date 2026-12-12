"""Lint rules for the Dogwood temporal profile (intent §6 revision 1, §8b
item 9; ADR-0002).

- DW-TP-1 (error): `tp(t)` outside the past operator in an aggregate.
  `formerly within W P && tp(t)` parses as `(formerly within W P) && tp(t)`.
- DW-POL-1 (error): `unless temporal`, a temporal marker inside a Cedar
  expression, or `!` over a temporal operator: the polarity flips.
- DW-QUOTA-1 (error): more than 3 temporal operators in one policy
  (AgentCore quota).
- DW-PROFILE-1 (error): outside the profile: `previous`, macros (`def`,
  calls, `?p` / `$t`), `guardrails`.
- DW-SESSION-1 (note): reset-sensitive. A new caller-chosen session id
  (empty history) lifts a forbid or grants a permit. Defence in depth
  only (temporal trust-base assumption).
- DW-SESSION-0 (info): a session reset can only remove access
  (history-monotone permit prerequisite, or anti-monotone forbid).
- DW-PARSE (error): Dogwood rejects the file, or this parser disagrees
  with Dogwood.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from authztools.lint.dogwood.source import SourceFile
from authztools.lint.dogwood.temporal import (
    PAST_OPERATORS,
    And,
    Call,
    Comparison,
    Cond,
    Count,
    Exists,
    Formerly,
    Lit,
    Not,
    Previous,
    SigilCond,
    Since,
    Sum,
    TemporalSyntaxError,
    Tp,
    children,
    parse_condition,
    walk,
)

QUOTA = 3
OPERATORS = (Formerly, Previous, Since, Count, Sum)


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str  # error | warning | note | info
    policy: str | None
    line: int
    column: int
    message: str


class Mono(Enum):
    """How a condition changes as history grows (more past events)."""

    NEUTRAL = "neutral"  # does not read history
    UP = "up"  # more history can only make it true
    DOWN = "down"  # more history can only make it false
    UNKNOWN = "unknown"


def _combine(a: Mono, b: Mono) -> Mono:
    if a is Mono.NEUTRAL:
        return b
    if b is Mono.NEUTRAL or a is b:
        return a
    return Mono.UNKNOWN


def _flip(m: Mono) -> Mono:
    return {Mono.UP: Mono.DOWN, Mono.DOWN: Mono.UP}.get(m, m)


def _reads_history(n: object) -> bool:
    return any(isinstance(x, OPERATORS) for x in walk(n))


_UP_OPS = {">": Mono.UP, ">=": Mono.UP, "<": Mono.DOWN, "<=": Mono.DOWN}
_MIRROR = {">": "<", ">=": "<=", "<": ">", "<=": ">=", "==": "==", "!=": "!="}


def _agg_mono(agg: object) -> Mono:
    """count grows with history; sum grows only if every summand is >= 0."""
    if isinstance(agg, Count):
        return Mono.UP
    if isinstance(agg, Sum):
        nonneg = any(
            isinstance(c, Comparison)
            and (
                (isinstance(c.left, Lit) and c.left.value == agg.var and c.op in (">=", ">")
                 and isinstance(c.right, Lit) and c.right.kind == "int" and int(str(c.right.value)) >= 0)
                or (isinstance(c.right, Lit) and c.right.value == agg.var and c.op in ("<=", "<")
                    and isinstance(c.left, Lit) and c.left.kind == "int" and int(str(c.left.value)) >= 0)
            )
            for c in walk(agg.where)
        )  # fmt: skip
        return Mono.UP if nonneg else Mono.UNKNOWN
    return Mono.UNKNOWN


def _cmp_mono(c: Comparison, bound: dict[str, Mono]) -> Mono:
    """Monotonicity of `agg op k` / `k op agg`, or of `n op k` for an exists-bound aggregate value."""
    for side, other, op in ((c.left, c.right, c.op), (c.right, c.left, _MIRROR[c.op])):
        base = _agg_mono(side) if isinstance(side, Count | Sum) else None
        if base is None and isinstance(side, Lit) and side.kind == "ident" and str(side.value) in bound:
            base = bound[str(side.value)]
        if base is None or _reads_history(other):
            continue
        direction = _UP_OPS.get(op)
        if direction is None or base is Mono.UNKNOWN:
            return Mono.UNKNOWN
        return base if direction is Mono.UP else _flip(base)
    return Mono.UNKNOWN if _reads_history(c) else Mono.NEUTRAL


def monotonicity(c: object, bound: dict[str, Mono] | None = None) -> Mono:
    bound = bound or {}
    if isinstance(c, And):
        out = Mono.NEUTRAL
        for p in c.parts:
            out = _combine(out, monotonicity(p, bound))
        return out
    if isinstance(c, Not):
        return _flip(monotonicity(c.inner, bound))
    if isinstance(c, Formerly):
        return Mono.UP  # more past events can only add a match inside the window
    if isinstance(c, Previous | Since):
        return Mono.UNKNOWN
    if isinstance(c, Exists):
        # `exists (n). (agg == n && n op k)`: n stands for the aggregate value.
        b = dict(bound)
        parts = c.body.parts if isinstance(c.body, And) else (c.body,)
        for p in parts:
            if isinstance(p, Comparison) and p.op == "==":
                for agg, var in ((p.left, p.right), (p.right, p.left)):
                    if isinstance(agg, Count | Sum) and isinstance(var, Lit) and var.value == c.binder.name:
                        b[c.binder.name] = _agg_mono(agg)
        rest = [p for p in parts if not (isinstance(p, Comparison) and p.op == "==" and _reads_history(p))]
        if c.binder.name not in b:
            return Mono.UNKNOWN if _reads_history(c.body) else Mono.NEUTRAL
        out = Mono.NEUTRAL
        for p in rest:
            out = _combine(out, monotonicity(p, b))
        return out
    if isinstance(c, Comparison):
        return _cmp_mono(c, bound)
    return Mono.UNKNOWN if _reads_history(c) else Mono.NEUTRAL


def _tp_outside_scope(c: Cond) -> list[Tp]:
    """`tp(t)` in an aggregate body that is not inside a past operator of that body."""
    bad: list[Tp] = []

    def visit(n: object, in_past: bool) -> None:
        if isinstance(n, Tp) and not in_past:
            bad.append(n)
        if isinstance(n, Count | Sum):
            visit(n.where, False)
            return
        for ch in children(n):
            visit(ch, in_past or isinstance(n, PAST_OPERATORS))

    for n in walk(c):
        if isinstance(n, Count | Sum):
            visit(n.where, False)
    return list({id(t): t for t in bad}.values())


def lint_source(src: SourceFile) -> list[Finding]:
    out: list[Finding] = []

    def add(code: str, sev: str, policy: str | None, offset: int, msg: str) -> None:
        line, col = src.line_col(offset)
        out.append(Finding(code, sev, policy, line, col, msg))

    for off in src.macros:
        add("DW-PROFILE-1", "error", None, off, "macro definitions are outside the temporal profile")

    for pol in src.policies:
        operators = 0
        for cl in pol.clauses:
            for m in cl.embedded_temporal:
                add("DW-POL-1", "error", pol.id, m,
                    "temporal marker inside a Cedar expression: its polarity is not checked; "
                    "write it as a separate `when temporal { … }` clause")  # fmt: skip
            if cl.tag == "guardrails":
                add(
                    "DW-PROFILE-1",
                    "error",
                    pol.id,
                    cl.offset,
                    "`guardrails` conditions are outside the profile",
                )
            if cl.tag != "temporal":
                continue
            if cl.keyword == "unless":
                add("DW-POL-1", "error", pol.id, cl.offset,
                    "`unless temporal` flips the polarity of the temporal condition; "
                    "write a positive `when temporal` in a permit or forbid")  # fmt: skip
            try:
                cond = parse_condition(cl.body)
            except TemporalSyntaxError as e:
                msg = f"authztools cannot parse this temporal block although Dogwood accepts it: {e}"
                add("DW-PARSE", "error", pol.id, cl.body_offset + e.offset, msg)
                continue
            base = cl.body_offset
            nodes = list(walk(cond))
            operators += sum(isinstance(n, OPERATORS) for n in nodes)
            for n in nodes:
                if isinstance(n, Previous):
                    add(
                        "DW-PROFILE-1", "error", pol.id, base + n.span[0], "`previous` is outside the profile"
                    )
                elif isinstance(n, Call | SigilCond) or (
                    isinstance(n, Lit) and n.kind in ("param", "binder")
                ):
                    add("DW-PROFILE-1", "error", pol.id, base + n.span[0],  # pyright: ignore[reportAttributeAccessIssue]
                        "macro calls and sigils are outside the profile")  # fmt: skip
                elif isinstance(n, Not) and _reads_history(n.inner):
                    add("DW-POL-1", "error", pol.id, base + n.span[0],
                        "`!` over a temporal operator flips its polarity")  # fmt: skip
            for tp in _tp_outside_scope(cond):
                add("DW-TP-1", "error", pol.id, base + tp.span[0],
                    f"`tp({tp.var})` is outside the past operator's scope: `formerly within W P && tp(t)` "
                    "parses as `(formerly within W P) && tp(t)`, so the aggregate counts the wrong "
                    "timepoints; write `formerly within W (P && tp(t))`")  # fmt: skip
            m = monotonicity(cond)
            if cl.keyword == "unless":
                m = _flip(m)
            safe = (pol.effect == "permit" and m is Mono.UP) or (pol.effect == "forbid" and m is Mono.DOWN)
            if safe:
                add("DW-SESSION-0", "info", pol.id, cl.offset,
                    "a session reset (empty history) can only remove access")  # fmt: skip
            elif m is not Mono.NEUTRAL:
                what = (
                    "a new caller-chosen session id starts with empty history and lifts this forbid "
                    "(rate or budget cap)"
                    if pol.effect == "forbid" and m is Mono.UP
                    else "a new caller-chosen session id starts with empty history and may grant access"
                    if pol.effect == "permit"
                    else "the effect of a session reset on this condition cannot be classified"
                )
                add("DW-SESSION-1", "note", pol.id, cl.offset,
                    f"{what}: defence in depth only, not access control, unless session ids are "
                    "server-assigned (temporal trust-base assumption, ADR-0002)")  # fmt: skip
        if operators > QUOTA:
            add("DW-QUOTA-1", "error", pol.id, pol.offset,
                f"{operators} temporal operators; AgentCore allows at most {QUOTA} per policy")  # fmt: skip
    return out

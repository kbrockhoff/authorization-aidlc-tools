"""Parser for the body of a Dogwood `temporal { … }` block.

A rule-for-rule port of dogwood-language 1.2.1
`src/extension/temporal/grammar.pest` (a PEG): same ordered choices,
keyword guards and precedence. In particular:

- `&&` is the loosest operator; `!` binds tighter than `since` and `&&`;
- `formerly within W X` takes an `atom`, so `formerly within W P && tp(t)`
  is `(formerly within W P) && tp(t)` (lint DW-TP-1);
- `exists (x: T). φ` scopes maximally to the right.

Dogwood itself stays authoritative for validity (`dogwood check-parse`);
this parser exists because Dogwood does not expose its AST.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import TypeVar

T = TypeVar("T")
Span = tuple[int, int]

_WS = re.compile(r"(?:\s+|//[^\n\r]*)*")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_INT = re.compile(r"-?[0-9]+")
_STRING = re.compile(r'"(?:\\.|[^"\\])*"')
_PARAM = re.compile(r"\?[A-Za-z_][A-Za-z0-9_]*")
_BINDER = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*(?:\$[0-9]+)*")
_IDENT_CHAR = re.compile(r"[A-Za-z0-9_]")


class TemporalSyntaxError(ValueError):
    def __init__(self, message: str, offset: int) -> None:
        super().__init__(message)
        self.offset = offset


# --------------------------------------------------------------------------- AST


@dataclass(frozen=True)
class Node:
    span: Span


@dataclass(frozen=True)
class And(Node):
    parts: tuple[Cond, ...]


@dataclass(frozen=True)
class Not(Node):
    inner: Cond


@dataclass(frozen=True)
class Window(Node):
    amount: int | None  # None: a macro parameter
    unit: str | None
    param: str | None = None


@dataclass(frozen=True)
class Since(Node):
    left: Cond
    window: Window
    right: Cond


@dataclass(frozen=True)
class Formerly(Node):
    window: Window
    body: Cond


@dataclass(frozen=True)
class Previous(Node):
    window: Window
    body: Cond


@dataclass(frozen=True)
class Binder(Node):
    name: str
    type: str


@dataclass(frozen=True)
class Exists(Node):
    binder: Binder
    body: Cond


@dataclass(frozen=True)
class Tp(Node):
    var: str


@dataclass(frozen=True)
class Call(Node):
    name: str
    args: tuple[object, ...]


@dataclass(frozen=True)
class Predicate(Node):
    action: str
    kind: str
    args: tuple[tuple[str, Term], ...]


@dataclass(frozen=True)
class SigilCond(Node):
    name: str


@dataclass(frozen=True)
class Refined(Node):
    base: Predicate | SigilCond
    blocks: tuple[tuple[tuple[str, Term], ...], ...]


@dataclass(frozen=True)
class Comparison(Node):
    op: str
    left: Term
    right: Term


@dataclass(frozen=True)
class Arith(Node):
    op: str
    left: Term
    right: Term


@dataclass(frozen=True)
class Count(Node):
    binders: tuple[Binder, ...]
    where: Cond


@dataclass(frozen=True)
class Sum(Node):
    var: str
    binders: tuple[Binder, ...]
    where: Cond


@dataclass(frozen=True)
class Lit(Node):
    kind: str  # int | string | bool | decimal | entity | context | scope | wildcard | param | binder | ident
    value: object


@dataclass(frozen=True)
class Array(Node):
    items: tuple[Term, ...]


Cond = And | Not | Since | Formerly | Previous | Exists | Tp | Call | Refined | Comparison
Term = Arith | Count | Sum | Call | Lit | Array

PAST_OPERATORS = (Formerly, Previous, Since)


def children(n: object) -> Iterator[object]:
    """Direct child nodes, in source order."""
    if not isinstance(n, Node):
        return
    for f in n.__dataclass_fields__:
        if f == "span":
            continue
        v = getattr(n, f)
        stack = [v]
        while stack:
            x = stack.pop(0)
            if isinstance(x, Node):
                yield x
            elif isinstance(x, tuple):
                stack[0:0] = list(x)  # pyright: ignore[reportUnknownArgumentType]


def walk(n: object) -> Iterator[object]:
    yield n
    for c in children(n):
        yield from walk(c)


# --------------------------------------------------------------------------- parser


@dataclass
class _P:
    s: str
    i: int = 0
    furthest: int = 0
    expected: set[str] = field(default_factory=set[str])

    # -- lexical

    def ws(self) -> None:
        m = _WS.match(self.s, self.i)
        if m:
            self.i = m.end()

    def fail(self, what: str) -> None:
        if self.i > self.furthest:
            self.furthest, self.expected = self.i, {what}
        elif self.i == self.furthest:
            self.expected.add(what)

    def lit(self, t: str) -> bool:
        self.ws()
        if self.s.startswith(t, self.i):
            self.i += len(t)
            return True
        self.fail(repr(t))
        return False

    def kw(self, word: str) -> bool:
        """`!glued_word ~ "word"`: the word, not followed by an identifier character."""
        self.ws()
        end = self.i + len(word)
        if self.s.startswith(word, self.i) and not _IDENT_CHAR.match(self.s, end):
            self.i = end
            return True
        self.fail(repr(word))
        return False

    def rx(self, r: re.Pattern[str], what: str) -> str | None:
        self.ws()
        m = r.match(self.s, self.i)
        if not m:
            self.fail(what)
            return None
        self.i = m.end()
        return m.group(0)

    def attempt(self, f: Callable[[], T | None]) -> T | None:
        start = self.i
        r = f()
        if r is None:
            self.i = start
        return r

    def first(self, *alts: Callable[[], object | None]) -> object | None:
        for a in alts:
            r = self.attempt(a)
            if r is not None:
                return r
        return None

    def start(self) -> int:
        self.ws()
        return self.i

    # -- conditions

    def condition(self) -> Cond | None:
        s = self.start()
        first = self.conjunct_or_since()
        if first is None:
            return None
        parts: list[Cond] = [first]
        while True:
            save = self.i
            if not self.lit("&&"):
                self.i = save
                break
            nxt = self.conjunct_or_since()
            if nxt is None:
                self.i = save
                break
            parts.append(nxt)
        return parts[0] if len(parts) == 1 else And((s, self.i), tuple(parts))

    def conjunct_or_since(self) -> Cond | None:
        s = self.start()
        left = self.neg_conjunct()
        if left is None:
            return None

        def since_tail() -> tuple[Window, Cond] | None:
            if not self.kw("since"):
                return None
            w = self.within()
            if w is None:
                return None
            a = self.atom()
            return None if a is None else (w, a)

        tail = self.attempt(since_tail)
        return left if tail is None else Since((s, self.i), left, tail[0], tail[1])

    def neg_conjunct(self) -> Cond | None:
        s = self.start()
        bangs = 0
        while True:
            save = self.i
            self.ws()
            # `!` but not `!=` (a comparison operator never starts a conjunct anyway)
            if self.s.startswith("!", self.i) and not self.s.startswith("!=", self.i):
                self.i += 1
                bangs += 1
            else:
                self.i = save
                break
        c = self.conjunct()
        if c is None:
            return None
        for _ in range(bangs):
            c = Not((s, self.i), c)
        return c

    def conjunct(self) -> Cond | None:
        return self.first(  # type: ignore[return-value]
            self.comparison,
            self.parenthesized,
            self.temporal_op,
            self.exists_op,
            self.tp_op,
            self.call,
            self.refinable,
        )  # pyright: ignore[reportReturnType]

    def parenthesized(self) -> Cond | None:
        if not self.lit("("):
            return None
        c = self.condition()
        if c is None or not self.lit(")"):
            return None
        return c

    def tp_op(self) -> Tp | None:
        s = self.start()
        if not self.lit("tp") or not self.lit("("):
            return None
        v = self.binder_slot()
        if v is None or not self.lit(")"):
            return None
        return Tp((s, self.i), v)

    def exists_op(self) -> Exists | None:
        s = self.start()
        if not self.kw("exists"):
            return None
        b = self.typed_binder()
        if b is None or not self.lit("."):
            return None
        body = self.condition()
        return None if body is None else Exists((s, self.i), b, body)

    def temporal_op(self) -> Cond | None:
        return self.first(self.once_op, self.previous_op)  # pyright: ignore[reportReturnType]

    def once_op(self) -> Formerly | None:
        s = self.start()
        if not self.kw("formerly"):
            return None
        w = self.within()
        a = None if w is None else self.atom()
        return None if w is None or a is None else Formerly((s, self.i), w, a)

    def previous_op(self) -> Previous | None:
        s = self.start()
        if not self.kw("previous"):
            return None
        w = self.within()
        a = None if w is None else self.atom()
        return None if w is None or a is None else Previous((s, self.i), w, a)

    def atom(self) -> Cond | None:
        return self.first(  # pyright: ignore[reportReturnType]
            self.parenthesized, self.tp_op, self.call, self.refinable, self.comparison
        )

    # -- predicates

    def qualified_action(self) -> str | None:
        parts = [self.rx(_IDENT, "identifier")]
        if parts[0] is None:
            return None
        while True:
            save = self.i
            if self.lit("::"):
                nxt = self.rx(_IDENT, "identifier")
                if nxt is not None:
                    parts.append(nxt)
                    continue
            self.i = save
            break
        if not self.lit("::"):
            return None
        sid = self.rx(_STRING, "string")
        return None if sid is None else "::".join(p for p in parts if p) + "::" + sid

    def predicate(self) -> Predicate | None:
        s = self.start()
        act = self.qualified_action()
        if act is None or not self.lit("::"):
            return None
        kind = self.rx(_IDENT, "event kind")
        if kind is None or not self.lit("{"):
            return None
        args = self.attempt(self.named_arg_list) or ()
        if not self.lit("}"):
            return None
        return Predicate((s, self.i), act, kind, args)

    def named_arg_list(self) -> tuple[tuple[str, Term], ...] | None:
        first = self.named_arg()
        if first is None:
            return None
        out = [first]
        while True:
            save = self.i
            if self.lit(","):
                a = self.named_arg()
                if a is not None:
                    out.append(a)
                    continue
            self.i = save
            return tuple(out)

    def named_arg(self) -> tuple[str, Term] | None:
        path = self.field_path()
        if path is None or not self.lit(":"):
            return None
        t = self.term()
        return None if t is None else (path, t)

    def field_path(self) -> str | None:
        parts = [self.rx(_IDENT, "field")]
        if parts[0] is None:
            return None
        while True:
            save = self.i
            if self.lit("."):
                nxt = self.rx(_IDENT, "field")
                if nxt is not None:
                    parts.append(nxt)
                    continue
            self.i = save
            return ".".join(p for p in parts if p)

    def refinable(self) -> Refined | Predicate | SigilCond | None:
        s = self.start()
        base = self.first(self.predicate, self.sigil_cond)
        if base is None:
            return None
        blocks: list[tuple[tuple[str, Term], ...]] = []
        while True:
            save = self.i
            if self.lit("{"):
                args = self.attempt(self.named_arg_list) or ()
                if self.lit("}"):
                    blocks.append(args)
                    continue
            self.i = save
            break
        if not blocks:
            return base  # type: ignore[return-value]  # pyright: ignore[reportReturnType]
        return Refined((s, self.i), base, tuple(blocks))  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]

    def sigil_cond(self) -> SigilCond | None:
        s = self.start()
        p = self.rx(_PARAM, "?param")
        return None if p is None else SigilCond((s, self.i), p)

    # -- comparison / arithmetic

    def comparison(self) -> Comparison | None:
        s = self.start()
        left = self.arith()
        if left is None:
            return None
        op = None
        self.ws()
        for o in ("<=", ">=", "!=", "==", "<", ">"):
            if self.s.startswith(o, self.i):
                op = o
                self.i += len(o)
                break
        if op is None:
            self.fail("comparison operator")
            return None
        right = self.arith()
        return None if right is None else Comparison((s, self.i), op, left, right)

    def arith(self) -> Term | None:
        s = self.start()
        left = self.arith_mul()
        if left is None:
            return None
        while True:
            save = self.i
            self.ws()
            op = self.s[self.i] if self.i < len(self.s) and self.s[self.i] in "+-" else None
            if op is None:
                self.i = save
                return left
            self.i += 1
            right = self.arith_mul()
            if right is None:
                self.i = save
                return left
            left = Arith((s, self.i), op, left, right)

    def arith_mul(self) -> Term | None:
        s = self.start()
        left = self.term()
        if left is None:
            return None
        while True:
            save = self.i
            if not self.lit("*"):
                self.i = save
                return left
            right = self.term()
            if right is None:
                self.i = save
                return left
            left = Arith((s, self.i), "*", left, right)

    # -- aggregates

    def agg_expr(self) -> Term | None:
        return self.first(self.sum_expr, self.count_expr, self.call)  # pyright: ignore[reportReturnType]

    def sum_expr(self) -> Sum | None:
        s = self.start()
        if not self.kw("sum"):
            return None
        var = self.binder_slot()
        bs = None if var is None else self.for_binders()
        if var is None or bs is None or not self.kw("where"):
            return None
        w = self.condition()
        return None if w is None else Sum((s, self.i), var, bs, w)

    def count_expr(self) -> Count | None:
        s = self.start()
        if not self.kw("count"):
            return None
        bs = self.for_binders()
        if bs is None or not self.kw("where"):
            return None
        w = self.condition()
        return None if w is None else Count((s, self.i), bs, w)

    def for_binders(self) -> tuple[Binder, ...] | None:
        if not self.kw("for"):
            return None
        first = self.typed_binder()
        if first is None:
            return None
        out = [first]
        while True:
            save = self.i
            if self.lit(","):
                b = self.typed_binder()
                if b is not None:
                    out.append(b)
                    continue
            self.i = save
            break
        return tuple(out) if self.lit(".") else None

    def typed_binder(self) -> Binder | None:
        s = self.start()
        if not self.lit("("):
            return None
        name = self.binder_slot()
        if name is None or not self.lit(":"):
            return None
        parts = [self.rx(_IDENT, "type")]
        if parts[0] is None:
            return None
        while True:
            save = self.i
            if self.lit("::"):
                nxt = self.rx(_IDENT, "type")
                if nxt is not None:
                    parts.append(nxt)
                    continue
            self.i = save
            break
        if not self.lit(")"):
            return None
        return Binder((s, self.i), name, "::".join(p for p in parts if p))

    def binder_slot(self) -> str | None:
        for r, what in ((_PARAM, "?param"), (_BINDER, "$binder"), (_IDENT, "identifier")):
            v = self.attempt(lambda r=r, what=what: self.rx(r, what))
            if v is not None:
                return v
        return None

    def within(self) -> Window | None:
        s = self.start()
        if not self.kw("within"):
            return None
        p = self.attempt(lambda: self.rx(_PARAM, "?param"))
        if p is not None:
            return Window((s, self.i), None, None, p)
        n = self.rx(_INT, "integer")
        if n is None:
            return None
        self.ws()
        if self.i < len(self.s) and self.s[self.i] in "smhd":
            unit = self.s[self.i]
            self.i += 1
            return Window((s, self.i), int(n), unit)
        self.fail("time unit")
        return None

    # -- calls

    def call(self) -> Call | None:
        s = self.start()
        name = self.rx(_IDENT, "identifier")
        if name is None or not self.lit("("):
            return None
        args: list[object] = []
        first = self.call_arg()
        if first is not None:
            args.append(first)
            while True:
                save = self.i
                if self.lit(","):
                    a = self.call_arg()
                    if a is not None:
                        args.append(a)
                        continue
                self.i = save
                break
        if not self.lit(")"):
            return None
        return Call((s, self.i), name, tuple(args))

    def call_arg(self) -> object | None:
        def interval() -> Window | None:
            s = self.start()
            n = self.rx(_INT, "integer")
            if n is None:
                return None
            self.ws()
            if self.i < len(self.s) and self.s[self.i] in "smhd":
                self.i += 1
                return Window((s, self.i), int(n), self.s[self.i - 1])
            return None

        return self.first(interval, self.condition, self.term)

    # -- terms

    def term(self) -> Term | None:
        return self.first(  # pyright: ignore[reportReturnType]
            self.entity,
            self.decimal_lit,
            self.paren_agg,
            self.paren_arith,
            self.agg_expr,
            lambda: self.simple(_INT, "int", int),
            lambda: self.simple(_STRING, "string", str),
            lambda: self.keyword_lit("true", True),
            lambda: self.keyword_lit("false", False),
            self.array,
            self.context_field,
            self.scope_field,
            lambda: self.simple(re.compile(r"\*"), "wildcard", str),
            lambda: self.simple(_PARAM, "param", str),
            lambda: self.simple(_BINDER, "binder", str),
            lambda: self.simple(_IDENT, "ident", str),
        )

    def simple(self, r: re.Pattern[str], kind: str, conv: Callable[[str], object]) -> Lit | None:
        s = self.start()
        v = self.rx(r, kind)
        return None if v is None else Lit((s, self.i), kind, conv(v))

    def keyword_lit(self, word: str, value: bool) -> Lit | None:
        s = self.start()
        return Lit((s, self.i), "bool", value) if self.kw(word) else None

    def entity(self) -> Lit | None:
        s = self.start()
        q = self.qualified_action()
        return None if q is None else Lit((s, self.i), "entity", q)

    def decimal_lit(self) -> Lit | None:
        s = self.start()
        if not self.lit("decimal") or not self.lit("("):
            return None
        v = self.rx(_STRING, "string")
        return None if v is None or not self.lit(")") else Lit((s, self.i), "decimal", v)

    def paren_agg(self) -> Term | None:
        if not self.lit("("):
            return None
        a = self.agg_expr()
        return None if a is None or not self.lit(")") else a

    def paren_arith(self) -> Term | None:
        if not self.lit("("):
            return None
        a = self.arith()
        return None if a is None or not self.lit(")") else a

    def array(self) -> Array | None:
        s = self.start()
        if not self.lit("["):
            return None
        items: list[Term] = []
        first = self.term()
        if first is not None:
            items.append(first)
            while True:
                save = self.i
                if self.lit(","):
                    t = self.term()
                    if t is not None:
                        items.append(t)
                        continue
                self.i = save
                break
        return None if not self.lit("]") else Array((s, self.i), tuple(items))

    def context_field(self) -> Lit | None:
        s = self.start()
        if not self.lit("context"):
            return None
        parts: list[str] = []
        while True:
            save = self.i
            if self.lit("."):
                f = self.rx(_IDENT, "field")
                if f is not None:
                    parts.append(f)
                    continue
            self.i = save
            break
        return Lit((s, self.i), "context", ".".join(parts)) if parts else None

    def scope_field(self) -> Lit | None:
        s = self.start()
        root = None
        for w in ("principal", "resource"):
            if self.attempt(lambda w=w: w if self.kw(w) else None):
                root = w
                break
        if root is None:
            return None
        parts = [root]
        while True:
            save = self.i
            if self.lit("."):
                f = self.rx(_IDENT, "field")
                if f is not None:
                    parts.append(f)
                    continue
            self.i = save
            break
        return Lit((s, self.i), "scope", ".".join(parts))


def parse_condition(body: str) -> Cond:
    """Parse a temporal block body; raises TemporalSyntaxError."""
    p = _P(body)
    c = p.condition()
    p.ws()
    if c is None or p.i != len(body):
        at = max(p.furthest, p.i)
        exp = ", ".join(sorted(p.expected)) or "end of block"
        raise TemporalSyntaxError(f"cannot parse temporal block at offset {at} (expected {exp})", at)
    return c

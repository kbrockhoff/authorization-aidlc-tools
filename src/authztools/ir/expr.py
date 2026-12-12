"""Boolean structure of rule conditions, shared by every translator.

A condition is a tree of And / Or / Not / Const over target-specific
leaves. The helpers here know nothing about the leaves except, for
`fold`, whether a leaf is untranslatable.

Polarity: a leaf occurrence is *negated* if it sits under an odd number of
`!` (an `unless` clause counts as one). The **fail-closed folding rule**
replaces an untranslatable leaf by the constant that makes the target
stricter than the source:

| effect | leaf occurrence | replaced by |
|---|---|---|
| permit | positive | false |
| permit | negated | true |
| forbid | positive | true |
| forbid | negated | false |
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Const:
    value: bool


@dataclass(frozen=True)
class And:
    left: Any
    right: Any


@dataclass(frozen=True)
class Or:
    left: Any
    right: Any


@dataclass(frozen=True)
class Not:
    arg: Any


TRUE = Const(True)
FALSE = Const(False)
CONNECTIVES = (And, Or, Not, Const)


def leaves(e: Any, negated: bool = False) -> Iterator[tuple[Any, bool]]:
    """Every leaf with its polarity (True = under an odd number of `!`)."""
    match e:
        case And(left=a, right=b) | Or(left=a, right=b):
            yield from leaves(a, negated)
            yield from leaves(b, negated)
        case Not(arg=a):
            yield from leaves(a, not negated)
        case Const():
            return
        case _:
            yield e, negated


def simplify(e: Any) -> Any:
    """Constant folding only; structure is otherwise kept."""
    match e:
        case And(left=a, right=b):
            a, b = simplify(a), simplify(b)
            if FALSE in (a, b):
                return FALSE
            if a == TRUE:
                return b
            return a if b == TRUE else And(a, b)
        case Or(left=a, right=b):
            a, b = simplify(a), simplify(b)
            if TRUE in (a, b):
                return TRUE
            if a == FALSE:
                return b
            return a if b == FALSE else Or(a, b)
        case Not(arg=a):
            a = simplify(a)
            return Const(not a.value) if isinstance(a, Const) else Not(a)
        case _:
            return e


def any_of(es: list[Any]) -> Any:
    out: Any = FALSE
    for x in es:
        out = x if out == FALSE else Or(out, x)
    return out


def all_of(es: list[Any]) -> Any:
    out: Any = TRUE
    for x in es:
        out = x if out == TRUE else And(out, x)
    return out


def nnf(e: Any, negate: Callable[[Any], Any] | None = None) -> Any:
    """Negation normal form: `!` only directly above leaves (De Morgan).

    With `negate`, a negated leaf is rewritten by it (e.g. `!(x <= c)` to
    `x > c`); otherwise it stays `Not(leaf)`. Translators must apply their
    leaf rules in NNF so a bound under `!` gets the flipped polarity.
    """

    def go(x: Any, neg: bool) -> Any:
        match x:
            case And(left=a, right=b):
                return Or(go(a, True), go(b, True)) if neg else And(go(a, False), go(b, False))
            case Or(left=a, right=b):
                return And(go(a, True), go(b, True)) if neg else Or(go(a, False), go(b, False))
            case Not(arg=a):
                return go(a, not neg)
            case Const(value=v):
                return Const(not v) if neg else x
            case _:
                if not neg:
                    return x
                return negate(x) if negate is not None else Not(x)

    return go(e, False)


@dataclass(frozen=True)
class Folding:
    """An untranslatable leaf replaced by the constant that makes the target stricter."""

    rule: str
    leaf: str
    reason: str
    replaced_with: bool


def fail_closed_value(effect: str, negated: bool) -> bool:
    """The constant that makes the target stricter for a leaf of this polarity."""
    return (effect == "forbid") != negated


def fold(
    e: Any,
    effect: str,
    rule: str,
    untranslatable: Callable[[Any], tuple[str, str] | None],
    report: list[Folding],
    negated: bool = False,
) -> Any:
    """Replace every untranslatable leaf (`untranslatable(leaf)` returns
    `(text, reason)`) by its fail-closed constant, and report each one."""
    match e:
        case And(left=a, right=b):
            return And(
                fold(a, effect, rule, untranslatable, report, negated),
                fold(b, effect, rule, untranslatable, report, negated),
            )
        case Or(left=a, right=b):
            return Or(
                fold(a, effect, rule, untranslatable, report, negated),
                fold(b, effect, rule, untranslatable, report, negated),
            )
        case Not(arg=a):
            return Not(fold(a, effect, rule, untranslatable, report, not negated))
        case Const():
            return e
        case _:
            u = untranslatable(e)
            if u is None:
                return e
            value = fail_closed_value(effect, negated)
            report.append(Folding(rule=rule, leaf=u[0], reason=u[1], replaced_with=value))
            return Const(value)

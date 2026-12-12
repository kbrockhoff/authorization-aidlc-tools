"""Data model of the Keto translator: relation expressions and tuples."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass


class TranslationError(Exception):
    """The source cannot be translated safely; nothing is emitted."""


# --------------------------------------------------------------------------- expressions


@dataclass(frozen=True)
class Rel:
    """`principal in resource.<relation>` -> `this.related.<relation>.includes(ctx.subject)`."""

    relation: str


@dataclass(frozen=True)
class Ttu:
    """`principal in resource.<via>.<relation>` (one-hop tuple-to-userset) -> `traverse`."""

    via: str
    relation: str


@dataclass(frozen=True)
class Mat:
    """Entity-attribute condition, materialised into relation `name` for the snapshot."""

    name: str
    expr: str
    rule: str


@dataclass(frozen=True)
class Untranslatable:
    """A leaf Keto cannot express (reads `context`, or an unsupported construct)."""

    expr: str
    reason: str


@dataclass(frozen=True)
class Const:
    value: bool


@dataclass(frozen=True)
class And:
    left: Expr
    right: Expr


@dataclass(frozen=True)
class Or:
    left: Expr
    right: Expr


@dataclass(frozen=True)
class Not:
    arg: Expr


Expr = Rel | Ttu | Mat | Untranslatable | Const | And | Or | Not
TRUE = Const(True)
FALSE = Const(False)


def leaves(e: Expr, negated: bool = False) -> Iterator[tuple[Expr, bool]]:
    """Every leaf with its polarity (True = under an odd number of `!`)."""
    match e:
        case And(left=a, right=b) | Or(left=a, right=b):
            yield from leaves(a, negated)
            yield from leaves(b, negated)
        case Not(arg=a):
            yield from leaves(a, not negated)
        case _:
            yield e, negated


def simplify(e: Expr) -> Expr:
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


def any_of(es: list[Expr]) -> Expr:
    out: Expr = FALSE
    for x in es:
        out = x if out == FALSE else Or(out, x)
    return out


# --------------------------------------------------------------------------- tuples


@dataclass(frozen=True, order=True)
class SubjectSet:
    namespace: str
    object: str
    relation: str  # "" = the object itself (target of a traverse relation)


@dataclass(frozen=True)
class KetoTuple:
    namespace: str
    object: str
    relation: str
    subject_id: str | None = None
    subject_set: SubjectSet | None = None

    def __post_init__(self) -> None:
        if (self.subject_id is None) == (self.subject_set is None):
            raise ValueError("a tuple has exactly one of subject_id and subject_set")

    def sort_key(self) -> tuple[str, str, str, str, SubjectSet]:
        return (
            self.namespace,
            self.object,
            self.relation,
            self.subject_id or "",
            self.subject_set or SubjectSet("", "", ""),
        )

    @property
    def node(self) -> SubjectSet:
        return SubjectSet(self.namespace, self.object, self.relation)

    def to_json(self) -> dict[str, object]:
        d: dict[str, object] = {"namespace": self.namespace, "object": self.object, "relation": self.relation}
        if self.subject_set is not None:
            s = self.subject_set
            d["subject_set"] = {"namespace": s.namespace, "object": s.object, "relation": s.relation}
        else:
            d["subject_id"] = self.subject_id
        return d

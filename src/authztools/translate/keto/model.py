"""Data model of the Keto translator: relation expressions and tuples."""

from __future__ import annotations

from dataclasses import dataclass

from authztools.ir.expr import FALSE, TRUE, And, Const, Not, Or, any_of, leaves, simplify

__all__ = [
    "FALSE",
    "TRUE",
    "And",
    "Const",
    "Expr",
    "KetoTuple",
    "Mat",
    "Not",
    "Or",
    "Rel",
    "SubjectSet",
    "TranslationError",
    "Ttu",
    "Untranslatable",
    "any_of",
    "leaves",
    "simplify",
]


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


Expr = Rel | Ttu | Mat | Untranslatable | Const | And | Or | Not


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

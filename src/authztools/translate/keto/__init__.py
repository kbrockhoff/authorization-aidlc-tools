"""Ory Keto translator (OPL namespaces, relation tuples, keto.yml), with
depth safety (authztools-x96): relations read under `!` are flattened to
direct subject ids, `max_read_depth` is computed from the data, and
`depth.check` must pass before anything is emitted."""

from authztools.translate.keto.depth import DepthFinding, check
from authztools.translate.keto.model import KetoTuple, SubjectSet, TranslationError
from authztools.translate.keto.translator import I6Result, KetoTranslation, prove_i6, translate

__all__ = [
    "DepthFinding",
    "I6Result",
    "KetoTranslation",
    "KetoTuple",
    "SubjectSet",
    "TranslationError",
    "check",
    "prove_i6",
    "translate",
]

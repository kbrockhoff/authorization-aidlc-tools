"""Evaluate the generated Keto permits over the generated tuples (authztools-1bp.23).

Answers "would Keto allow subject S to do action A on object O?" for the
audit report's effective access (`enforced_on`), without a running Keto.
It follows the OPL the translator emits (render.opl):

- `Rel(r)` / `Mat(name)`: `this.related.r.includes(ctx.subject)`. The subject
  is in the relation directly, or through a subject set, expanded
  recursively (nested groups);
- `Ttu(via, r)`: `this.related.via.traverse((x) => x.related.r.includes(...))`,
  over the objects the `via` relation points at;
- `!`, `&&`, `||` and constants (untranslatable leaves are already folded).

Read depth is unbounded here, as in the Cedar model. The translator sizes
`max_read_depth` so the real Keto reaches every path. `authztools keto diff`
and the live test of this module check that against a running Keto.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from authztools.translate.keto.model import (
    And,
    Const,
    Expr,
    Mat,
    Not,
    Or,
    Rel,
    SubjectSet,
    TranslationError,
    Ttu,
    Untranslatable,
)
from authztools.translate.keto.translator import KetoTranslation


@dataclass
class Evaluator:
    t: KetoTranslation
    _ids: dict[SubjectSet, set[str]] = field(default_factory=lambda: defaultdict(set))
    _sets: dict[SubjectSet, list[SubjectSet]] = field(default_factory=lambda: defaultdict(list))
    _memo: dict[tuple[SubjectSet, str], bool] = field(default_factory=dict[tuple[SubjectSet, str], bool])

    def __post_init__(self) -> None:
        for x in self.t.tuples:
            if x.subject_id is not None:
                self._ids[x.node].add(x.subject_id)
            elif x.subject_set is not None:
                self._sets[x.node].append(x.subject_set)

    def includes(self, node: SubjectSet, subject: str) -> bool:
        """`subject` is a member of `node` (namespace:object#relation), through subject sets too."""
        key = (node, subject)
        if key in self._memo:
            return self._memo[key]
        self._memo[key] = False  # a cycle contributes nothing (the translator rejects cyclic data)
        found = subject in self._ids.get(node, ()) or any(
            s.relation and self.includes(s, subject) for s in self._sets.get(node, ())
        )
        self._memo[key] = found
        return found

    def _eval(self, e: Expr, ns: str, obj: str, subject: str) -> bool:
        match e:
            case Rel(relation=r) | Mat(name=r):
                return self.includes(SubjectSet(ns, obj, r), subject)
            case Ttu(via=v, relation=r):
                return any(
                    self.includes(SubjectSet(s.namespace, s.object, r), subject)
                    for s in self._sets.get(SubjectSet(ns, obj, v), ())
                    if not s.relation
                )
            case Const(value=b):
                return b
            case And(left=a, right=b):
                return self._eval(a, ns, obj, subject) and self._eval(b, ns, obj, subject)
            case Or(left=a, right=b):
                return self._eval(a, ns, obj, subject) or self._eval(b, ns, obj, subject)
            case Not(arg=a):
                return not self._eval(a, ns, obj, subject)
            case Untranslatable():
                raise TranslationError(f"unfolded untranslatable leaf {e!r} in a Keto permit")
            case _:
                raise TranslationError(f"cannot evaluate {e!r}")

    def allows(self, subject: str, action: str, namespace: str, obj: str) -> bool:
        """Keto's answer to check(namespace:obj#action@subject); no permit means deny."""
        body = self.t.permits.get((namespace, action))
        return body is not None and self._eval(body, namespace, obj, subject)

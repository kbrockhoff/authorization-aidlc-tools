"""Apply a Keto translation's tuples to a running Keto (the tool owns every
tuple, ADR-0002).

Order matters, because a partly applied change must never be more
permissive than both the old and the new state:

1. insert missing exclusions (tuples of relations read under `!`);
2. delete excess grants;
3. insert missing grants;
4. delete excess exclusions.

A relation read both under `!` and without it has no safe order: inserting
or deleting its tuples can briefly widen access either way. Such changes
are refused (`ApplyError`), and nothing is written.

After applying, drift is re-checked and must be empty.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from authztools.toolchain import KetoClient
from authztools.translate.keto.live import DriftItem, drift
from authztools.translate.keto.translator import KetoTranslation

ORDER = ("missing-exclusion", "excess-grant", "missing-grant", "excess-exclusion")


class ApplyError(ValueError):
    """The change cannot be applied without a moment more permissive than both states."""


@dataclass
class ApplyPlan:
    steps: list[tuple[str, list[dict[str, Any]]]] = field(
        default_factory=list[tuple[str, list[dict[str, Any]]]]
    )

    @property
    def changes(self) -> int:
        return sum(len(ts) for _, ts in self.steps)


def plan(keto: KetoClient, t: KetoTranslation) -> ApplyPlan:
    items = drift(keto, t).items
    mixed = [i for i in items if i.kind.endswith("-mixed")]
    if mixed:
        rels = sorted({f"{i.tuple['namespace']}.{i.tuple['relation']}" for i in mixed})
        raise ApplyError(f"{len(mixed)} changes to relations read both under `!` and without it ({rels})")
    by_kind: dict[str, list[DriftItem]] = {k: [] for k in ORDER}
    for i in items:
        by_kind[i.kind].append(i)
    return ApplyPlan([(k, [i.tuple for i in by_kind[k]]) for k in ORDER if by_kind[k]])


def execute(keto: KetoClient, p: ApplyPlan) -> None:
    for kind, tuples in p.steps:
        if kind.startswith("missing"):
            keto.write(tuples)
        else:
            keto.delete(tuples)

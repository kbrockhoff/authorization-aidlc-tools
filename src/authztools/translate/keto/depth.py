"""Depth safety for Keto (authztools-x96; spike findings Q3).

Keto v26.2.0, measured in the ReBAC spike:

- a direct grant checked through an OPL permit costs read depth 3, and each
  subject-set or `traverse` hop adds 2;
- the default `limit.max_read_depth` is 5, so deeper paths are silently
  denied (K5);
- when depth runs out under `!`, the check fails OPEN (K4: a user banned
  through a 6-deep group chain is allowed at depth 5).

So: relations read under `!` must hold only direct subject ids, and the
configured depth must cover the longest path in the data. `check` reports
violations; the translator refuses to emit output that has any.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from authztools.translate.keto.model import KetoTuple, SubjectSet, TranslationError

DIRECT_GRANT_COST = 3
HOP_COST = 2
# Headroom above the cost model. With it, the computed depth for the spike
# snapshot is 22, the value validated against a live Keto (0 gaps, 0 holes).
SAFETY_MARGIN = 3


@dataclass(frozen=True)
class DepthFinding:
    code: str  # KETO-NEG-SUBJECT-SET | KETO-DEPTH | KETO-CYCLE
    message: str


def longest_subject_set_chain(tuples: Iterable[KetoTuple]) -> int:
    """Edges on the longest userset -> nested-userset path (traverse edges excluded)."""
    g: dict[SubjectSet, set[SubjectSet]] = defaultdict(set)
    for t in tuples:
        if t.subject_set is not None and t.subject_set.relation:
            g[t.node].add(t.subject_set)
    memo: dict[SubjectSet, int] = {}

    def edges(n: SubjectSet, stack: tuple[SubjectSet, ...]) -> int:
        if n in memo:
            return memo[n]
        if n in stack:
            raise TranslationError(f"cycle in relationship data at {n}")
        d = max((1 + edges(c, (*stack, n)) for c in g.get(n, ())), default=0)
        memo[n] = d
        return d

    return max((edges(n, ()) for n in list(g)), default=0)


def required_read_depth(chain_edges: int, traverse_hops: int) -> int:
    """Read depth the deepest access path needs under the measured cost model."""
    return DIRECT_GRANT_COST + HOP_COST * (chain_edges + traverse_hops)


def configured_read_depth(chain_edges: int, traverse_hops: int) -> int:
    return required_read_depth(chain_edges, traverse_hops) + SAFETY_MARGIN


def check(
    tuples: Iterable[KetoTuple],
    negated_relations: frozenset[str],
    max_read_depth: int,
    traverse_hops: int,
) -> list[DepthFinding]:
    """All depth-safety violations of a tuple set served at `max_read_depth`."""
    ts = list(tuples)
    findings: list[DepthFinding] = []
    for t in ts:
        if t.relation in negated_relations and t.subject_set is not None:
            s = t.subject_set
            findings.append(
                DepthFinding(
                    "KETO-NEG-SUBJECT-SET",
                    f"{t.namespace}:{t.object}#{t.relation} is read under `!` but holds subject set "
                    f"{s.namespace}:{s.object}#{s.relation}; Keto fails open when depth runs out "
                    "under negation, so it must hold only direct subject ids",
                )
            )
    try:
        chain = longest_subject_set_chain(ts)
    except TranslationError as e:
        return [*findings, DepthFinding("KETO-CYCLE", str(e))]
    need = required_read_depth(chain, traverse_hops)
    if max_read_depth < need:
        findings.append(
            DepthFinding(
                "KETO-DEPTH",
                f"max_read_depth {max_read_depth} < {need} needed for the longest path "
                f"({chain} subject-set hops, {traverse_hops} traverse hops); deeper grants are "
                "silently denied",
            )
        )
    return findings

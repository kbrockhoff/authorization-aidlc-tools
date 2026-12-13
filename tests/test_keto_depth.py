"""Keto depth safety (authztools-x96), offline: tuples from the ReBAC fixture."""

from __future__ import annotations

import itertools
import json
from typing import Any

import pytest

from authztools.translate.keto import depth
from authztools.translate.keto.encoding import Encoding
from authztools.translate.keto.model import KetoTuple, SubjectSet, TranslationError
from authztools.translate.keto.tuples import flatten, from_entities, members
from golden_cases import REPO

ENTITIES: list[dict[str, Any]] = json.loads((REPO / "tests/fixtures/rebac/entities.json").read_text())
ENC = Encoding(
    principal_type="User",
    group_types=frozenset({"Group"}),
    relations={ns: frozenset({"viewer", "editor", "owner", "banned"}) for ns in ("Folder", "Document")},
    traversals={"Folder": {}, "Document": {"folder": "Folder"}},
    actions={"Folder": ("view", "edit", "share"), "Document": ("view", "edit", "share", "delete", "purge")},
)
NEGATED = frozenset({"banned"})
NOTES_BANNED = SubjectSet("Document", "notes", "banned")


def raw() -> list[KetoTuple]:
    return from_entities(ENTITIES, ENC)


def test_flatten_turns_negated_relations_into_direct_subject_ids() -> None:
    flat = flatten(raw(), NEGATED)
    banned = [t for t in flat if t.relation == "banned"]
    assert all(t.subject_set is None for t in banned)
    # mallory is banned on notes only through the 6-deep group chain q0 -> ... -> q5.
    assert {t.subject_id for t in banned if t.node == NOTES_BANNED} == {"carol", "mallory"}


def test_flatten_keeps_positive_relations_nested() -> None:
    before = [t for t in raw() if t.relation != "banned"]
    after = [t for t in flatten(raw(), NEGATED) if t.relation != "banned"]
    assert before == after


def test_flatten_preserves_membership() -> None:
    assert members(raw())[NOTES_BANNED] == members(flatten(raw(), NEGATED))[NOTES_BANNED]


def test_depth_is_computed_from_the_data() -> None:
    flat = flatten(raw(), NEGATED)
    chain = depth.longest_subject_set_chain(flat)
    assert chain == 7
    assert depth.required_read_depth(chain, 1) == 19
    assert depth.configured_read_depth(chain, 1) == 22  # the value validated against live Keto
    assert depth.check(flat, NEGATED, 22, 1) == []


def test_deeper_data_needs_more_depth() -> None:
    flat = flatten(raw(), NEGATED)
    chain = depth.longest_subject_set_chain(flat)
    # A new nested-group chain one hop longer than anything in the snapshot.
    z = [SubjectSet("Group", f"z{i}", "members") for i in range(chain + 2)]
    deeper = [
        *flat,
        *(KetoTuple("Group", a.object, "members", subject_set=b) for a, b in itertools.pairwise(z)),
    ]
    assert depth.longest_subject_set_chain(deeper) == chain + 1
    assert depth.check(flat, NEGATED, depth.required_read_depth(chain, 1), 1) == []
    assert [f.code for f in depth.check(deeper, NEGATED, depth.required_read_depth(chain, 1), 1)] == [
        "KETO-DEPTH"
    ]
    assert depth.check(deeper, NEGATED, depth.configured_read_depth(chain + 1, 1), 1) == []


def test_K4_negated_relation_with_nested_subject_sets_is_rejected() -> None:
    """K4: banned kept as nested subject sets (fails open at default depth in live Keto)."""
    findings = depth.check(raw(), NEGATED, 22, 1)
    assert [f.code for f in findings] == ["KETO-NEG-SUBJECT-SET"]
    assert "Document:notes#banned" in findings[0].message
    assert "Group:q5#members" in findings[0].message


def test_K5_default_max_read_depth_is_rejected() -> None:
    """K5: correct tuples, but Keto left at its default max_read_depth 5."""
    findings = depth.check(flatten(raw(), NEGATED), NEGATED, 5, 1)
    assert [f.code for f in findings] == ["KETO-DEPTH"]
    assert "5 < 19" in findings[0].message


def test_cycle_is_reported() -> None:
    a, b = SubjectSet("Group", "a", "members"), SubjectSet("Group", "b", "members")
    cyclic = [
        KetoTuple("Group", "a", "members", subject_set=b),
        KetoTuple("Group", "b", "members", subject_set=a),
    ]
    assert [f.code for f in depth.check(cyclic, NEGATED, 99, 0)] == ["KETO-CYCLE"]
    with pytest.raises(TranslationError, match="cycle"):
        flatten(cyclic, frozenset({"members"}))


def test_userset_attribute_must_match_encoding() -> None:
    bad = json.loads(json.dumps(ENTITIES))
    doc = next(e for e in bad if e["uid"] == {"type": "Document", "id": "notes"})
    doc["attrs"]["banned"]["__entity"]["id"] = "Document:spec#banned"
    with pytest.raises(TranslationError, match="ReBAC encoding"):
        from_entities(bad, ENC)


def test_negating_a_traverse_relation_cannot_be_flattened() -> None:
    with pytest.raises(TranslationError, match="traverse relation"):
        flatten(raw(), frozenset({"folder"}))

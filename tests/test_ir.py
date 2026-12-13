"""IR: boolean structure, polarity, fail-closed folding, ReBAC derivations (authztools-nxp)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from authztools.ir import rebac
from authztools.ir.expr import FALSE, TRUE, And, Const, Folding, Not, Or, fold, leaves, nnf
from authztools.ir.policy import CedarLeaf, read_policies
from authztools.toolchain import Toolchain
from golden_cases import REPO

FX = REPO / "tests" / "fixtures"


# --------------------------------------------------------------------------- expressions (offline)


def test_nnf_pushes_negation_to_leaves() -> None:
    e = Not(And("a", Or("b", Not("c"))))
    assert nnf(e) == Or(Not("a"), And(Not("b"), "c"))
    assert nnf(Not(TRUE)) == FALSE


def test_nnf_rewrites_negated_leaves() -> None:
    """PR #2 note: `!(x <= c)` must become `x > c`, so the bound table sees the real polarity."""
    flip = {"x<=c": "x>c"}
    assert nnf(Not(And("x<=c", "y")), lambda leaf: flip.get(leaf, Not(leaf))) == Or("x>c", Not("y"))


@pytest.mark.parametrize(
    ("effect", "expr", "expected"),
    [
        ("permit", "u", FALSE),
        ("permit", Not("u"), Not(TRUE)),
        ("forbid", "u", TRUE),
        ("forbid", Not("u"), Not(FALSE)),
    ],
)
def test_fold_is_fail_closed(effect: str, expr: Any, expected: Any) -> None:
    report: list[Folding] = []
    out = fold(expr, effect, "R", lambda leaf: ("u", "test") if leaf == "u" else None, report)
    assert out == expected
    assert [(f.rule, f.leaf, f.replaced_with) for f in report] == [
        ("R", "u", next(x.value for x in [expected, getattr(expected, "arg", None)] if isinstance(x, Const)))
    ]


def test_leaf_polarity() -> None:
    assert list(leaves(And("a", Not(Or("b", Not("c")))))) == [("a", False), ("b", True), ("c", False)]


# --------------------------------------------------------------------------- Cedar policies


@pytest.mark.toolchain
def test_read_reference_policies(toolchain: Toolchain) -> None:
    rules = {
        r.id: r for r in read_policies(toolchain.cedar.translate_policy(FX / "reference" / "policies.cedar"))
    }
    assert len(rules) == 18
    assert all(not u.leaf.text.startswith("{") for r in rules.values() for u in r.leaf_uses())  # all rendered
    # P4 is a forbid with an `unless`: the unless leaves widen access.
    p4 = [(u.leaf.text, u.negated, u.permissive) for u in rules["P4"].leaf_uses()]
    assert p4[0] == ("(resource.table has row_region_column)", False, False)
    assert all(neg and perm for _, neg, perm in p4[1:])
    # A2's amount bound is a permissive leaf of a permit (authztools-c52 under-approximates it).
    a2 = {u.leaf.text: u for u in rules["A2.sales"].leaf_uses()}
    bound = a2['context.input.amount.lessThanOrEqual(decimal("500.0"))']
    assert bound.permissive and bound.fail_closed_value is False
    assert isinstance(bound.leaf, CedarLeaf) and bound.leaf.reads("context")


# --------------------------------------------------------------------------- ReBAC


def _schema(tc: Toolchain, fixture: str) -> dict[str, Any]:
    return tc.cedar.translate_schema(FX / fixture / "schema.cedarschema")


def _entities(fixture: str) -> list[dict[str, Any]]:
    return json.loads((FX / fixture / "entities.json").read_text())


def _decl(tc: Toolchain, fixture: str, text: str | None = None) -> rebac.Declarations:
    return rebac.load(text or (FX / fixture / "rebac.yaml").read_text(), _schema(tc, fixture))


def _uset_edges(es: list[dict[str, Any]]) -> set[tuple[str, str]]:
    return {
        (e["uid"]["id"], p["id"])
        for e in es
        if e["uid"]["type"] == "Userset"
        for p in e["parents"]
        if p["type"] == "Userset"
    }


@pytest.mark.toolchain
@pytest.mark.parametrize(
    "rewrite",
    ["viewer | parent.viewer & !banned", "viewer & editor", "!banned"],
)
def test_rewrites_needing_intersection_or_exclusion_are_rejected(toolchain: Toolchain, rewrite: str) -> None:
    text = f"relations:\n  Folder:\n    viewer: '{rewrite}'\n"
    with pytest.raises(rebac.DeclarationError) as e:
        _decl(toolchain, "rebac-derived", text)
    assert [f.code for f in e.value.findings] == ["REBAC-REWRITE"]


@pytest.mark.toolchain
@pytest.mark.parametrize(
    ("text", "msg"),
    [
        ("relations:\n  Folder:\n    viewer: viewer | owner_of.viewer\n", "not an entity attribute"),
        ("relations:\n  Folder:\n    viewer: viewer | parent.nope\n", "has no relation"),
        ("relations:\n  Folder:\n    classification: classification\n", "not a Userset-typed attribute"),
        ("relations:\n  Folder:\n    viewer: viewer |\n", "bad rewrite"),
        ("relations:\n  Nope:\n    viewer: viewer\n", "not an entity type"),
        ("relations:\n  Folder:\n    viewer: !banned\n", "invalid YAML"),  # unquoted `!` is a YAML tag
    ],
)
def test_bad_declarations(toolchain: Toolchain, text: str, msg: str) -> None:
    with pytest.raises(rebac.DeclarationError, match=msg):
        _decl(toolchain, "rebac-derived", text)


@pytest.mark.toolchain
def test_spike_snapshot_hand_writes_folder_inheritance(toolchain: Toolchain) -> None:
    fs = rebac.lint_snapshot(_decl(toolchain, "rebac"), _entities("rebac"))
    assert {f.code for f in fs} == {"REBAC-EDGE-UNDECLARED"}
    assert len(fs) == 9  # 3 folder-to-folder links x viewer/editor/owner
    assert all(f.where.startswith('Userset::"Folder:') for f in fs)


@pytest.mark.toolchain
def test_derived_edges_reproduce_the_spike_edges(toolchain: Toolchain) -> None:
    d = _decl(toolchain, "rebac-derived")
    raw = _entities("rebac-derived")
    assert rebac.lint_snapshot(d, raw, materialised=False) == []
    m = rebac.materialise(d, raw)
    assert _uset_edges(m) == _uset_edges(_entities("rebac"))  # the spike's 21 hand-written edges
    assert rebac.lint_snapshot(d, m) == []
    gone = next(e for e in m if e["uid"] == {"type": "Userset", "id": "Folder:eng#viewer"})
    gone["parents"] = []
    assert {f.code for f in rebac.lint_snapshot(d, m)} == {"REBAC-EDGE-MISSING"}


@pytest.mark.toolchain
def test_cycles_are_rejected(toolchain: Toolchain) -> None:
    d = _decl(toolchain, "rebac-derived")
    groups = _entities("rebac-derived")
    next(e for e in groups if e["uid"] == {"type": "Group", "id": "q5"})["parents"].append(
        {"type": "Group", "id": "q0"}
    )
    assert "REBAC-CYCLE" in {f.code for f in rebac.lint_snapshot(d, groups, materialised=False)}
    folders = _entities("rebac-derived")
    root = next(e for e in folders if e["uid"] == {"type": "Folder", "id": "root"})
    root["attrs"]["parent"] = {"__entity": {"type": "Folder", "id": "drafts"}}  # a folder loop
    assert "REBAC-CYCLE" in {f.code for f in rebac.lint_snapshot(d, folders, materialised=False)}


@pytest.mark.toolchain
def test_userset_attribute_mismatch(toolchain: Toolchain) -> None:
    es = _entities("rebac-derived")
    next(e for e in es if e["uid"] == {"type": "Document", "id": "notes"})["attrs"]["viewer"] = {
        "__entity": {"type": "Userset", "id": "Document:spec#viewer"}
    }
    codes = {f.code for f in rebac.lint_snapshot(_decl(toolchain, "rebac-derived"), es, materialised=False)}
    assert "REBAC-USERSET-MISMATCH" in codes


@pytest.mark.toolchain
def test_keto_translates_a_materialised_derived_snapshot(toolchain: Toolchain, tmp_path: Path) -> None:
    from authztools.translate.keto import translate  # noqa: PLC0415

    d = _decl(toolchain, "rebac-derived")
    ents = tmp_path / "entities.json"
    ents.write_text(json.dumps(rebac.materialise(d, _entities("rebac-derived"))))
    F = FX / "rebac-derived"
    t = translate(toolchain, F / "schema.cedarschema", F / "policies.cedar", ents)
    spike = {
        json.dumps(x, sort_keys=True)
        for x in json.loads((FX / "rebac" / "spike-out" / "tuples.json").read_text())
    }
    got = {json.dumps(x.to_json(), sort_keys=True) for x in t.tuples}
    parent = {g for g in got if '"relation": "parent"' in g}
    assert got - parent == spike  # the same tuples as the live-validated spike output ...
    assert len(parent) == 3  # ... plus the folder tree as a traverse relation
    assert t.i6 is not None and t.i6.status.value == "proved"


@pytest.mark.toolchain
def test_cli_lint_rebac(toolchain: Toolchain, tmp_path: Path) -> None:
    from authztools.cli import EXIT_UNSOUND, main  # noqa: PLC0415

    del toolchain

    def args(fx: str, entities: Path | None = None) -> list[str]:
        f = FX / fx
        ents = str(entities or f / "entities.json")
        return ["lint", "rebac", "--schema", str(f / "schema.cedarschema"), "--entities", ents,
                "--declarations", str(f / "rebac.yaml")]  # fmt: skip

    assert main(args("rebac")) == EXIT_UNSOUND  # hand-written folder inheritance
    out = tmp_path / "materialised.json"
    assert main([*args("rebac-derived"), "--materialise", str(out)]) == 0
    assert main(args("rebac-derived", out)) == 0

"""verify: invariants as SymCC queries, hygiene, evidence (authztools-rzv)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from authztools.cli import EXIT_REFUSED, EXIT_UNSOUND, main
from authztools.toolchain import ProofStatus, Toolchain
from authztools.verify.hygiene import hygiene
from authztools.verify.invariants import InvariantError, load, summary, verify
from golden_cases import REPO

pytestmark = pytest.mark.toolchain

R = REPO / "tests" / "fixtures" / "reference"
SCHEMA, POLICIES, ENTITIES = R / "schema.cedarschema", R / "policies.cedar", R / "entities.json"
INVARIANTS = load(R / "invariants.yaml")

# Seeded source defects and the invariants SymCC refutes (spikes/policy-language/cedar/results/defects.json).
DEFECTS = {
    "X1a": {"I2"}, "X1b": {"I2"}, "X2": {"R1"}, "X3": {"I3", "I4", "I7"}, "X4": {"I7"},
    "X6a": {"I3"}, "X6b": {"I2", "I3"}, "X7": {"I7"}, "X8": {"I7"},
}  # fmt: skip


def test_reference_policy_proves_every_invariant(toolchain: Toolchain) -> None:
    s = summary(verify(toolchain, SCHEMA, POLICIES, ENTITIES, INVARIANTS))
    assert {k: (v["status"], v["queries"]) for k, v in s.items()} == {
        "I1": ("proved", 1), "I2": ("proved", 18), "I3": ("proved", 1), "I4": ("proved", 4),
        "I5": ("proved", 10), "I7": ("proved", 1), "R1": ("proved", 5),
    }  # fmt: skip


@pytest.mark.parametrize("defect", sorted(DEFECTS))
def test_seeded_defects_are_refuted_with_confirmed_counterexamples(toolchain: Toolchain, defect: str) -> None:
    results = verify(toolchain, SCHEMA, R / "defects" / defect / "policies.cedar", ENTITIES, INVARIANTS)
    refuted = {r.invariant.id for r in results if r.status is ProofStatus.REFUTED}
    assert refuted == DEFECTS[defect]
    assert all(r.status is ProofStatus.PROVED for r in results if r.invariant.id not in refuted)
    for r in results:
        for o in r.failing():
            assert o.counterexample is not None, (r.invariant.id, o.env, o.note)


def test_hygiene_matches_the_spike(toolchain: Toolchain) -> None:
    flagged = {h.rule: h.flags for h in hygiene(toolchain, SCHEMA, POLICIES) if h.flags}
    # Forbids on actions nothing permits: default deny already covers them.
    assert flagged == {"P7": ["redundant"], "A3": ["redundant"], "P6.agent": ["redundant"]}


def test_filter_matching_nothing_is_an_error(toolchain: Toolchain, tmp_path: Path) -> None:
    f = tmp_path / "inv.yaml"
    check = "      - query: always-denies\n        where: {actions: [nope]}\n"
    f.write_text("invariants:\n  - id: X\n    checks:\n" + check)
    (r,) = verify(toolchain, SCHEMA, POLICIES, ENTITIES, load(f))
    assert r.status is ProofStatus.ERROR and r.note and "matches no request environment" in r.note


@pytest.mark.parametrize(
    "text",
    [
        "invariants:\n  - id: X\n    checks:\n      - query: implies\n        where: {}\n",
        "invariants:\n  - id: X\n    checks:\n      - query: always-denies\n        envelope: a.cedar\n",
        "invariants:\n  - id: X\n    checks: []\n",
        "invariants:\n" + "  - id: X\n    checks: [{query: always-denies}]\n" * 2,
    ],
)
def test_bad_declarations(tmp_path: Path, text: str) -> None:
    f = tmp_path / "inv.yaml"
    f.write_text(text)
    with pytest.raises(InvariantError):
        load(f)


def test_cli_verify_writes_replayable_evidence(
    toolchain: Toolchain, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    del toolchain
    base = [
        "verify",
        "--schema",
        str(SCHEMA),
        "--entities",
        str(ENTITIES),
        "--invariants",
        str(R / "invariants.yaml"),
    ]
    assert main([*base, "--policies", str(POLICIES), "--hygiene", "--json", str(tmp_path / "ok.json")]) == 0
    doc = json.loads((tmp_path / "ok.json").read_text())
    assert doc["hygiene"]["P7"]["flags"] == ["redundant"]

    bundle = tmp_path / "bundle"
    x7 = R / "defects" / "X7" / "policies.cedar"
    assert main([*base, "--policies", str(x7), "--bundle", str(bundle)]) == EXIT_UNSOUND
    assert "I7: REFUTED" in capsys.readouterr().out
    (cx,) = sorted((bundle / "evidence" / "counterexamples").glob("*.json"))
    assert main(["explain", "--bundle", str(bundle), "--counterexample", cx.stem]) == 0

    bad = tmp_path / "bad.yaml"
    bad.write_text("invariants:\n  - id: X\n    checks: []\n")
    assert main([*base[:5], "--invariants", str(bad), "--policies", str(POLICIES)]) == EXIT_REFUSED

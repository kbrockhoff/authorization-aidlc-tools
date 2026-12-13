"""Keto translator against the real toolchain (authztools-x96 acceptance)."""

from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from authztools.cli import EXIT_REFUSED, main
from authztools.toolchain import ProofStatus, Toolchain
from authztools.translate.keto import KetoTranslation, TranslationError, depth, prove_i6, translate
from authztools.translate.keto.model import FALSE, And, Not, simplify
from authztools.translate.keto.tuples import from_entities
from golden_cases import REPO

pytestmark = pytest.mark.toolchain

F = REPO / "tests" / "fixtures" / "rebac"
SPIKE = F / "spike-out"


@pytest.fixture(scope="module")
def reference(toolchain: Toolchain) -> KetoTranslation:
    return translate(toolchain, F / "schema.cedarschema", F / "policies.cedar", F / "entities.json")


def _tuple_set(tuples: list[dict[str, Any]]) -> set[str]:
    return {json.dumps(t, sort_keys=True) for t in tuples}


def test_reference_matches_live_validated_spike_output(reference: KetoTranslation) -> None:
    """The spike's output passed the exhaustive live-Keto diff (0 holes)."""
    files = reference.files()
    assert _tuple_set(json.loads(files["tuples.json"])) == _tuple_set(
        json.loads((SPIKE / "tuples.json").read_text())
    )

    def permit_lines(text: str) -> set[str]:
        return {line.strip() for line in text.splitlines() if "(ctx: Context)" in line or "omitted" in line}

    assert permit_lines(files["namespaces.keto.ts"]) == permit_lines(
        (SPIKE / "namespaces.keto.ts").read_text()
    )


def test_keto_yml_sets_max_read_depth_from_the_data(reference: KetoTranslation) -> None:
    yml = reference.files()["keto.yml"]
    assert re.search(r"^  max_read_depth: 22$", yml, re.M)
    assert re.search(r"^  experimental_strict_mode: true$", yml, re.M)
    assert reference.chain_edges == 7 and reference.traverse_hops == 1
    assert reference.max_read_depth >= reference.required_read_depth


def test_negated_relations_hold_only_direct_subject_ids(reference: KetoTranslation) -> None:
    assert reference.negated_relations == {"banned", "m_r8_contractor_0"}
    negated = [t for t in reference.tuples if t.relation in reference.negated_relations]
    assert negated and all(t.subject_set is None for t in negated)
    assert reference.findings == []


def test_reference_reports_untranslatable_and_proves_I6(reference: KetoTranslation) -> None:
    s = reference.summary()
    assert [(u["rule"], u["leaf"], u["replaced_with"]) for u in s["untranslatable"]] == [
        ("R5.purge", "context.mfa", False)
    ]
    assert s["omitted_permits"] == ["Document.purge"]
    assert reference.i6 is not None and reference.i6.status is ProofStatus.PROVED


def test_K4_unflattened_negated_relation_is_detected(
    reference: KetoTranslation, toolchain: Toolchain
) -> None:
    """K4: the SymCC I6 proof cannot see it (it assumes unbounded depth); the depth check does."""
    ents = json.loads((F / "entities.json").read_text())
    mats = [t for t in reference.tuples if t.relation.startswith("m_")]
    k4 = replace(reference, tuples=[*from_entities(ents, reference.encoding), *mats])
    i6 = prove_i6(toolchain, k4, F / "policies.cedar")
    assert i6.status is ProofStatus.PROVED
    codes = {f.code for f in depth.check(k4.tuples, k4.negated_relations, 5, k4.traverse_hops)}
    assert codes == {"KETO-NEG-SUBJECT-SET", "KETO-DEPTH"}


def test_K5_default_depth_is_detected(reference: KetoTranslation) -> None:
    findings = depth.check(reference.tuples, reference.negated_relations, 5, reference.traverse_hops)
    assert [f.code for f in findings] == ["KETO-DEPTH"]


def test_K1_dropped_forbid_is_refuted_by_I6(reference: KetoTranslation, toolchain: Toolchain) -> None:
    """Sanity check that the proof has teeth: drop every forbid from the permits."""

    def strip(e: Any) -> Any:
        return e.left if isinstance(e, And) and isinstance(e.right, Not) else e

    k1 = replace(
        reference, permits={k: simplify(strip(v)) if v != FALSE else v for k, v in reference.permits.items()}
    )
    assert prove_i6(toolchain, k1, F / "policies.cedar").status is ProofStatus.REFUTED


def test_negated_traverse_target_is_flattened(toolchain: Toolchain, tmp_path: Path) -> None:
    pol = tmp_path / "policies.cedar"
    pol.write_text(
        (F / "policies.cedar").read_text()
        + '\n@id("R9.folder_ban")\nforbid (principal, action, resource is Document)\n'
        + "when { principal in resource.folder.banned };\n"
    )
    t = translate(toolchain, F / "schema.cedarschema", pol, F / "entities.json")
    assert "banned" in t.negated_relations
    assert all(t.subject_set is None for t in t.tuples if t.relation == "banned")
    assert t.i6 is not None and t.i6.status is ProofStatus.PROVED


def test_cyclic_relationship_data_is_refused(toolchain: Toolchain, tmp_path: Path) -> None:
    ents = json.loads((F / "entities.json").read_text())
    q0 = next(e for e in ents if e["uid"] == {"type": "Group", "id": "q0"})
    q5 = next(e for e in ents if e["uid"] == {"type": "Group", "id": "q5"})
    q5["parents"].append({"type": "Group", "id": "q0"})
    assert q0["parents"]
    path = tmp_path / "entities.json"
    path.write_text(json.dumps(ents))
    with pytest.raises(TranslationError, match="cycle"):
        translate(toolchain, F / "schema.cedarschema", F / "policies.cedar", path, prove=False)


def test_cli_writes_outputs_and_refuses_unsafe_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = [
        "translate",
        "keto",
        "--schema",
        str(F / "schema.cedarschema"),
        "--policies",
        str(F / "policies.cedar"),
    ]
    assert main([*args, "--entities", str(F / "entities.json"), "--out", str(tmp_path / "out")]) == 0
    assert "max_read_depth 22" in capsys.readouterr().out
    assert (tmp_path / "out" / "keto.yml").is_file()

    ents = json.loads((F / "entities.json").read_text())
    next(e for e in ents if e["uid"] == {"type": "Group", "id": "q5"})["parents"].append(
        {"type": "Group", "id": "q0"}
    )
    bad = tmp_path / "cyclic.json"
    bad.write_text(json.dumps(ents))
    assert main([*args, "--entities", str(bad), "--out", str(tmp_path / "bad")]) == EXIT_REFUSED
    assert "cycle" in capsys.readouterr().err
    assert not (tmp_path / "bad").exists()

"""Keto live differential check and drift against a real Keto (authztools-nst)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from authztools.cli import EXIT_UNSOUND, main
from authztools.toolchain import KetoClient, Toolchain, ToolchainError
from authztools.translate.keto import KetoTranslation, translate
from authztools.translate.keto.live import diff, drift
from authztools.translate.keto.tuples import from_entities
from golden_cases import REPO

pytestmark = pytest.mark.toolchain

F = REPO / "tests" / "fixtures" / "rebac"
SCHEMA, POLICIES, ENTITIES = F / "schema.cedarschema", F / "policies.cedar", F / "entities.json"
SRC = ["--schema", str(SCHEMA), "--policies", str(POLICIES)]


@pytest.fixture(scope="module")
def ref(keto_toolchain: Toolchain) -> KetoTranslation:
    return translate(keto_toolchain, SCHEMA, POLICIES, ENTITIES, prove=False)


def _namespaces(t: KetoTranslation) -> list[str]:
    return ["User", "Group", *t.encoding.namespaces]


@pytest.fixture
def live(keto_toolchain: Toolchain, ref: KetoTranslation) -> Iterator[KetoClient]:
    """A Keto serving the reference translation, tuples loaded."""
    f = ref.files()
    with keto_toolchain.keto_server(f["keto.yml"], f["namespaces.keto.ts"], _namespaces(ref)) as k:
        k.write(t.to_json() for t in ref.tuples)
        yield k


# --------------------------------------------------------------------------- diff


def test_reference_diff_has_no_holes(keto_toolchain: Toolchain, ref: KetoTranslation) -> None:
    r = diff(keto_toolchain, ref, SCHEMA, POLICIES, ENTITIES)
    assert r.passed
    assert (r.requests, len(r.holes), len(r.unexplained_gaps), len(r.errors)) == (288, 0, 0, 0)
    # Every remaining gap is the reported untranslatable R5.purge (context.mfa).
    assert len(r.gaps) == 7
    assert all(g.action == "purge" and g.context == {"mfa": True} for g in r.gaps)


def test_K4_live_hole_is_found(keto_toolchain: Toolchain, ref: KetoTranslation) -> None:
    """K4 passes the SymCC proof; only the live engine shows the fail-open ban."""
    ents = json.loads(ENTITIES.read_text())
    mats = [t for t in ref.tuples if t.relation.startswith("m_")]
    k4 = replace(ref, tuples=[*from_entities(ents, ref.encoding), *mats], max_read_depth=5)
    r = diff(keto_toolchain, k4, SCHEMA, POLICIES, ENTITIES)
    assert not r.passed
    assert [(h.principal, h.action, h.resource) for h in r.holes] == [("mallory", "view", "Document:notes")]


def test_K5_silent_denies_fail_the_diff(keto_toolchain: Toolchain, ref: KetoTranslation) -> None:
    r = diff(keto_toolchain, replace(ref, max_read_depth=5), SCHEMA, POLICIES, ENTITIES)
    assert r.holes == []
    assert len(r.unexplained_gaps) == 51  # 58 gaps minus the 7 explained by R5.purge
    assert not r.passed


def test_unloaded_opl_is_refused(keto_toolchain: Toolchain, ref: KetoTranslation) -> None:
    """Keto reports ready even when the OPL fails to parse; the adapter must not."""
    f = ref.files()
    with (
        pytest.raises(ToolchainError, match="did not load namespaces"),
        keto_toolchain.keto_server(f["keto.yml"], "class Broken {", _namespaces(ref)),
    ):
        pass


def test_cli_keto_diff(capsys: pytest.CaptureFixture[str], keto_toolchain: Toolchain, tmp_path: Path) -> None:
    del keto_toolchain
    out = tmp_path / "diff.json"
    assert main(["keto", "diff", *SRC, "--entities", str(ENTITIES), "--json", str(out)]) == 0
    assert "0 holes, 0 unexplained gaps" in capsys.readouterr().out
    assert json.loads(out.read_text())["requests"] == 288


# --------------------------------------------------------------------------- drift


def _tuple(ns: str, obj: str, rel: str, sub: str) -> dict[str, Any]:
    return {"namespace": ns, "object": obj, "relation": rel, "subject_id": sub}


def test_no_drift(live: KetoClient, ref: KetoTranslation) -> None:
    r = drift(live, ref)
    assert r.items == [] and r.passed


def test_deleted_exclusion_fails_open(live: KetoClient, ref: KetoTranslation) -> None:
    gone = _tuple("Document", "notes", "banned", "mallory")
    live.delete([gone])
    r = drift(live, ref)
    assert [(i.kind, i.tuple, i.fails_open) for i in r.items] == [("missing-exclusion", gone, True)]
    assert not r.passed


def test_tuple_written_outside_the_tool_is_drift(live: KetoClient, ref: KetoTranslation) -> None:
    grant = _tuple("Document", "budget", "viewer", "zoe")
    ban = _tuple("Document", "spec", "banned", "zoe")
    live.write([grant, ban])
    kinds = {(i.kind, i.tuple["relation"], i.fails_open) for i in drift(live, ref).items}
    assert kinds == {("excess-grant", "viewer", True), ("excess-exclusion", "banned", False)}


def test_stale_materialised_forbid_fails_open(
    live: KetoClient, keto_toolchain: Toolchain, tmp_path: Path
) -> None:
    """frank becomes a contractor: the materialised R8 forbid in Keto is now stale."""
    ents = json.loads(ENTITIES.read_text())
    next(e for e in ents if e["uid"] == {"type": "User", "id": "frank"})["attrs"]["employment"] = "contractor"
    now = tmp_path / "entities.json"
    now.write_text(json.dumps(ents))
    r = drift(live, translate(keto_toolchain, SCHEMA, POLICIES, now, prove=False))
    stale = [i for i in r.items if i.materialised]
    assert stale and all(i.kind == "missing-exclusion" and i.tuple["subject_id"] == "frank" for i in stale)
    assert {i.tuple["object"] for i in stale} == {"spec", "budget"}  # the confidential documents
    assert not r.passed


def test_cli_keto_drift(live: KetoClient, capsys: pytest.CaptureFixture[str]) -> None:
    url = ["--entities", str(ENTITIES), "--read-url", live.read_url]
    assert main(["keto", "drift", *SRC, *url]) == 0
    live.delete([_tuple("Document", "notes", "banned", "mallory")])
    assert main(["keto", "drift", *SRC, *url]) == EXIT_UNSOUND
    assert "FAIL-OPEN missing-exclusion" in capsys.readouterr().out

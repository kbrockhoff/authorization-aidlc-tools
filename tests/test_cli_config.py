"""`authztools config`: validated authztools.yaml paths for CI workflows (authztools-1bp.19)."""

from __future__ import annotations

import json

import pytest

from authztools.cli import EXIT_REFUSED, main
from golden_cases import REPO

REBAC = str(REPO / "tests" / "fixtures" / "rebac" / "authztools.yaml")
REF = str(REPO / "tests" / "fixtures" / "reference" / "authztools.yaml")


def test_prints_sources_and_the_selected_target(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["config", "--config", REBAC, "--target", "app-keto", "--kind", "keto"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert d["schema"].endswith("rebac/schema.cedarschema")
    assert d["target"] == {
        "id": "app-keto",
        "kind": "keto",
        "config": d["target"]["config"],
        "account_state": None,
        "accept": [],
    }
    assert d["target"]["config"].endswith("rebac/keto.yml")


@pytest.mark.parametrize(
    "args",
    [
        ["--config", REBAC, "--target", "missing"],
        ["--config", REF, "--target", "aws-lf", "--kind", "keto"],
        ["--config", REBAC + ".absent"],
        ["--config", REF, "--kind", "keto"],  # --kind constrains a selected target only
    ],
)
def test_refuses_unknown_targets_kinds_and_files(args: list[str]) -> None:
    assert main(["config", *args]) == EXIT_REFUSED

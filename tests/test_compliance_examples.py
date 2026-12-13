"""Example compliance mappings (intent OQ #9) only reference evidence the reference report has."""

from __future__ import annotations

import json
from typing import Any

import jsonschema
import pytest
import yaml

from golden_cases import REPO

DESIGN = REPO / "docs" / "design"
EXAMPLES = sorted((DESIGN / "examples" / "compliance").glob("*.yaml"))
REPORT = json.loads((DESIGN / "examples" / "reference-audit-report.json").read_text())
SCHEMA = json.loads((DESIGN / "audit-report.schema.json").read_text())
CONTROL = jsonschema.Draft202012Validator(
    {"$ref": "#/$defs/compliance/properties/controls/items", "$defs": SCHEMA["$defs"]}
)


def test_three_frameworks() -> None:
    assert [p.name for p in EXAMPLES] == ["iso27001-2022.yaml", "nist-800-53.yaml", "soc2.yaml"]


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_mapping_references_real_evidence(path: Any) -> None:
    doc = yaml.safe_load(path.read_text())
    known = {p["id"] for p in REPORT["properties"]} | {t["id"] for t in REPORT["targets"]}
    assert doc["controls"]
    for c in doc["controls"]:
        row = {"framework": doc["framework"], "control": c["control"], "title": c["title"],
               "evidence": c["evidence"], "evidence_status": "met"}  # fmt: skip
        CONTROL.validate(row)  # pyright: ignore[reportUnknownMemberType]
        assert set(c["evidence"]) <= known, f"{path.name} {c['control']}: unknown evidence"


def test_packaged_schema_matches_the_design() -> None:
    """The report generator validates against a packaged copy of the design schema."""
    packaged = REPO / "src" / "authztools" / "report" / "audit-report.schema.json"
    assert packaged.read_bytes() == (DESIGN / "audit-report.schema.json").read_bytes()

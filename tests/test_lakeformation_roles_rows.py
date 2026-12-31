"""Lake Formation row filters with users in a shared role (authztools-ngl.12)."""

from __future__ import annotations

import json
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest

from authztools.report.run import generate
from authztools.report.run import load_config as load_report_config
from authztools.toolchain import ProofStatus, Toolchain
from authztools.translate.lakeformation import translator as lft
from authztools.translate.lakeformation.translator import LakeFormationPlan, translate
from golden_cases import REPO

F = REPO / "tests" / "fixtures" / "lf-roles-rows"
CONFIG = (F / "lakeformation.yaml").read_text()
ARN = "arn:aws:iam::111122223333:role/"


@pytest.fixture(scope="module")
def plan(toolchain: Toolchain) -> LakeFormationPlan:
    return translate(toolchain, F / "schema.cedarschema", F / "policies.cedar", F / "entities.json", CONFIG)


@pytest.mark.toolchain
def test_role_level_row_constraint_becomes_one_filter(plan: LakeFormationPlan) -> None:
    assert plan.i6 is ProofStatus.PROVED, plan.i6_failing
    [f] = plan.filters
    assert (f.principal, f.table, f.row_values, f.sql()) == (
        "us_analyst",
        "sales.orders",
        ("US",),
        "region IN ('US')",
    )
    assert f.column_names == ("order_id", "region", "amount") and "US.read" in f.source_rules
    tables = {g.principal: dict(g.expression).get("row_filtered") for g in plan.grants}
    # regional tables: whole for global analysts, filtered for US analysts, never for partners
    assert tables == {"global_analyst": ("true", "false"), "us_analyst": ("false",), "partner": ("false",)}


@pytest.mark.toolchain
def test_session_tag_row_constraint_fails_closed(plan: LakeFormationPlan) -> None:
    assert not any(f.principal == "partner" for f in plan.filters)
    assert any(g.startswith('Role::"partner" read') and "depends on regions" in g for g in plan.gaps)
    c = plan.completeness or {}
    assert c["lf_allows_source_denies"] == []
    assert {x.split()[0] for x in c["source_allows_lf_denies"]} == {
        "carol"
    }  # her EU rows are lost, not leaked


@pytest.mark.toolchain
def test_emitted_filters(plan: LakeFormationPlan, tmp_path: Path) -> None:
    plan.write(tmp_path)
    tf = json.loads((tmp_path / "terraform" / "main.tf.json").read_text())
    [dcf] = tf["resource"]["aws_lakeformation_data_cells_filter"].values()
    td = dcf["table_data"][0]
    assert (td["database_name"], td["table_name"], td["name"]) == ("sales", "orders", "orders__us_analyst")
    assert td["row_filter"][0]["filter_expression"] == "region IN ('US')"
    grants = [g for g in tf["resource"]["aws_lakeformation_permissions"].values() if "data_cells_filter" in g]
    assert [g["principal"] for g in grants] == [f"{ARN}us_analyst"] and grants[0]["permissions"] == ["SELECT"]
    cfn = json.loads((tmp_path / "cloudformation" / "lakeformation.template.json").read_text())
    kinds = [r["Type"] for r in cfn["Resources"].values()]
    assert kinds.count("AWS::LakeFormation::DataCellsFilter") == 1


@pytest.mark.toolchain
def test_a_filter_for_a_session_tag_value_is_refuted(toolchain: Toolchain, plan: LakeFormationPlan) -> None:
    """Granting partners the EU rows matches carol, the only fixture partner, so the
    snapshot check would pass; I6 is proved for every regions value and refutes it."""
    src = lft.load_source(
        toolchain, F / "schema.cedarschema", F / "policies.cedar", F / "entities.json", CONFIG
    )
    us = plan.filters[0]
    eu = replace(us, principal="partner", row_values=("EU",), source_rules=("PARTNER.row",))
    bad = replace(plan, filters=[*plan.filters, eu])
    bad.model = lft.render_model(bad, src)
    with tempfile.TemporaryDirectory() as d:
        status, failing = lft.prove_i6(
            toolchain, bad, src, F / "schema.cedarschema", F / "policies.cedar", Path(d)
        )
    assert status is ProofStatus.REFUTED
    assert any("Row" in x for x in failing)


@pytest.mark.toolchain
def test_report(toolchain: Toolchain, tmp_path: Path) -> None:
    r = generate(toolchain, load_report_config(F / "authztools.yaml"), tmp_path / "out")
    props = {p["id"]: p["result"] for p in r["properties"]}
    assert props["I_US_ROWS"] == "holds" and props["I6.aws-lf"] == "holds"
    assert r["verdict"]["status"] == "pass", r["verdict"]

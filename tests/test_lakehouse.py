"""lakehouse-abac target: terraform-aws-lakehouse attribute mappings from the
policy, proved against the module's semantics (authztools-ngl.4, ADR-0004)."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import yaml

from authztools.cli import EXIT_REFUSED, main
from authztools.report.attest import subjects
from authztools.report.run import generate
from authztools.report.run import load_config as load_report_config
from authztools.toolchain import ProofStatus, Toolchain
from authztools.translate.lakehouse import translator as lht
from authztools.translate.lakehouse.config import LakehouseError, lakeformation_text, load_config
from authztools.translate.lakehouse.translator import LakehousePlan, specialise, tfvars_path, translate
from golden_cases import REPO

F = REPO / "tests" / "fixtures" / "lakehouse"
CONFIG = (F / "lakehouse.yaml").read_text()
IDP = "arn:aws:iam::111122223333:saml-provider/corp-idp"
ROLES = ["arn:aws:iam::111122223333:role/analyst", "arn:aws:iam::111122223333:role/analyst_eu"]


def test_specialise_replaces_reads_of_one_principal_attribute() -> None:
    dept = {".": {"left": {"Var": "principal"}, "attr": "department"}}
    other = {".": {"left": {"Var": "principal"}, "attr": "level"}}
    res = {".": {"left": {"Var": "resource"}, "attr": "department"}}
    est = {"staticPolicies": {"p": {"conditions": [{"body": {"&&": {"left": dept, "right": [other, res]}}},
           {"body": {"has": {"left": {"Var": "principal"}, "attr": "department"}}}]}}}  # fmt: skip
    got = specialise(est, "department", {"__entity": {"type": "Department", "id": "sales"}})
    cond = got["staticPolicies"]["p"]["conditions"]
    assert cond[0]["body"]["&&"]["left"] == {"Value": {"__entity": {"type": "Department", "id": "sales"}}}
    assert cond[0]["body"]["&&"]["right"] == [other, res]  # other attributes and the resource stay
    assert cond[1]["body"] == {"Value": True}


# --------------------------------------------------------------------------- config


@pytest.fixture(scope="module")
def schema_json(toolchain: Toolchain) -> dict[str, Any]:
    return toolchain.cedar.translate_schema(F / "schema.cedarschema")


@pytest.mark.toolchain
def test_config_loads(schema_json: dict[str, Any]) -> None:
    c = load_config(CONFIG, schema_json)
    assert (c.tenant, c.method, c.zones, c.actions) == (
        "sales",
        "native_grant",
        ("consumption",),
        ("read", "describe"),
    )
    assert c.regulations == {"pii": "regulation_pii"} and c.tag("domain").kind == "enum"
    st = c.session["department"]
    assert (st.key, st.source, st.drives) == ("Department", IDP, "domain")
    assert (
        st.literal("Marketing") == 'Department::"marketing"'
        and c.session["level"].literal("Senior") == '"senior"'
    )
    assert yaml.safe_load(lakeformation_text(yaml.safe_load(CONFIG)))["role_type"] == "Role"


@pytest.mark.toolchain
@pytest.mark.parametrize(
    ("old", "new", "why"),
    [
        ("tenant: sales\n", "", "`tenant`"),
        ("role_type: Role ", "# ", "role_type is required"),
        ('  "regulation:pii"', "  zone", "tenant and zone are never driven"),
        ("  sensitivity:\n    level: table", "  sens:\n    level: table", "label 'sens'"),
        ("    drives: sensitivity\n", "    drives: domain\n", "both drive domain"),
        ("    values: {Senior: senior, Junior: junior}\n", "", "String attribute needs `values`"),
        ("Marketing: marketing, HR", "Marketing: marketing, Ops: ops, HR", "'ops' is not one of Department"),
        ("    key: Department\n", "    key: aws:Department\n", "not reserved"),
        ("method: native_grant", "method: magic", "method must be one of"),
        (f'    source: "{IDP}"\n    drives: domain', "    drives: domain", "`source` is required"),
    ],
)  # fmt: skip
def test_config_refusals(schema_json: dict[str, Any], old: str, new: str, why: str) -> None:
    assert old in CONFIG
    with pytest.raises(LakehouseError, match=why):
        load_config(CONFIG.replace(old, new, 1), schema_json)


# --------------------------------------------------------------------------- translation


def _translate(tc: Toolchain, config: str = CONFIG) -> LakehousePlan:
    return translate(tc, F / "schema.cedarschema", F / "policies.cedar", F / "entities.json", config)


@pytest.fixture(scope="module")
def plan(toolchain: Toolchain) -> LakehousePlan:
    return _translate(toolchain)


@pytest.mark.toolchain
def test_mappings_are_proved(plan: LakehousePlan) -> None:
    assert plan.i6 is ProofStatus.PROVED and plan.i6_failing == []
    assert plan.completeness is not None and plan.completeness["lf_allows_source_denies"] == []
    tf = plan.tfvars()["abac_attribute_mappings"]["sales"]
    internal = next(
        m for m in tf.values() if m["label"] == "domain" and m["sensitivity_values"] == ["public", "internal"]
    )
    assert internal["values"] == {
        "Finance": ["finance"],
        "Marketing": ["sales", "marketing"],
        "Sales": ["sales"],
    }
    assert internal["eligible_principals"] == ROLES  # both roles get the same mapping, merged
    assert internal["regulations"] == []  # PII columns are never read
    assert (internal["method"], internal["zones"], internal["trusted_tag_sources"]) == (
        "native_grant",
        ["consumption"],
        [IDP],
    )
    assert "HR" not in internal["values"]
    assert all(m["session_tag_key"] in ("Department", "Level") for m in tf.values())


@pytest.mark.toolchain
def test_unexpressible_rules_are_reported(plan: LakehousePlan) -> None:
    status = {r["rule"]: r["status"] for r in plan.report}
    assert status["DEPT.table"] == status["DEPT.column"] == status["PII"] == "translated"
    assert status["SENIOR.table"] == "not-granted" and status["WRITE"] == "untranslatable"
    assert any("Department='Sales'" in g and "depend on level" in g and "ngl.5" in g for g in plan.gaps)
    assert plan.completeness is not None
    assert set(plan.completeness["gaps_by_rule"]) == {"SENIOR.table"}


@pytest.mark.toolchain
def test_tfvars_written_only_for_proved_mappings(
    toolchain: Toolchain, plan: LakehousePlan, tmp_path: Path
) -> None:
    plan.write(tmp_path / "ok")
    f = tmp_path / "ok" / tfvars_path("sales")
    assert json.loads(f.read_text()) == plan.tfvars()
    assert json.loads((tmp_path / "ok" / "lakehouse-plan.json").read_text())["format"] == lht.FORMAT
    # Widen a mapping by hand: HR may read internal finance data. I6 refutes it and no tfvars is written.
    src = lht.load_source(
        toolchain, F / "schema.cedarschema", F / "policies.cedar", F / "entities.json",
        lakeformation_text(yaml.safe_load(CONFIG)),
    )  # fmt: skip
    m = next(m for m in plan.mappings if m.label == "domain" and ("regulation_pii", ("false",)) in m.statics)
    bad = replace(m, values=(*m.values, ("HR", ("finance",))))
    widened = LakehousePlan(
        plan.config, [bad if x is m else x for x in plan.mappings], plan.report, plan.gaps
    )
    widened.model = lht.render_model(widened, src)
    widened.bindings = plan.bindings
    lht.prove_i6(toolchain, widened, src, F / "schema.cedarschema", F / "policies.cedar", tmp_path)
    assert widened.i6 is ProofStatus.REFUTED and widened.i6_counterexamples
    widened.write(tmp_path / "ok")
    assert not f.exists()


@pytest.mark.toolchain
def test_cli(toolchain: Toolchain, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    del toolchain
    base = ["translate", "lakehouse-abac", "--schema", str(F / "schema.cedarschema"), "--policies",
            str(F / "policies.cedar"), "--entities", str(F / "entities.json")]  # fmt: skip
    assert main([*base, "--config", str(F / "lakehouse.yaml"), "--out", str(tmp_path / "ok")]) == 0
    assert "I6 (lakehouse model + bindings => source): proved" in capsys.readouterr().out
    assert (tmp_path / "ok" / tfvars_path("sales")).is_file()
    bad = tmp_path / "bad.yaml"
    bad.write_text(CONFIG.replace("tenant: sales\n", ""))
    assert main([*base, "--config", str(bad), "--out", str(tmp_path / "bad")]) == EXIT_REFUSED


@pytest.mark.toolchain
def test_report_attests_the_generated_tfvars(toolchain: Toolchain, tmp_path: Path) -> None:
    out = tmp_path / "out"
    r = generate(toolchain, load_report_config(F / "authztools.yaml"), out)
    assert next(p for p in r["properties"] if p["id"] == "I6.lakehouse")["result"] == "holds"
    assert "plans/lakehouse/" + tfvars_path("sales") in subjects(r, out)
    assumptions: list[dict[str, Any]] = r["assumptions"]
    assert {"T-LH.lakehouse", "T-LH-SESSION.lakehouse", "T-LH-ACCOUNT.lakehouse"} <= {
        a["id"] for a in assumptions
    }
    t = r["targets"][0]
    assert t["kind"] == "lakehouse-abac" and [u["rule"] for u in t["untranslatable"]] == ["WRITE"]
    assert t["untranslatable"][0]["acknowledged"] is True

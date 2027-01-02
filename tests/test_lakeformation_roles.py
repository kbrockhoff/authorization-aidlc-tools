"""Lake Formation with users in a shared role (authztools-ngl.2) and
session-tag provenance (authztools-ngl.3)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from authztools.cli import main
from authztools.lint.cedar import LintConfig, lint, session_tags
from authztools.report.run import generate
from authztools.report.run import load_config as load_report_config
from authztools.toolchain import ProofStatus, Toolchain
from authztools.translate.lakeformation.config import LakeFormationError, load_config, session_declaration
from authztools.translate.lakeformation.translator import AccountState, LakeFormationPlan, translate
from golden_cases import REPO

F = REPO / "tests" / "fixtures" / "lf-roles"
CONFIG = (F / "lakeformation.yaml").read_text()
IDP = "saml:https://idp.example.com/metadata"


@pytest.fixture(scope="module")
def schema_json(toolchain: Toolchain) -> dict[str, Any]:
    return toolchain.cedar.translate_schema(F / "schema.cedarschema")


def _translate(
    tc: Toolchain, entities: Path = F / "entities.json", account: AccountState | None = None
) -> LakeFormationPlan:
    return translate(tc, F / "schema.cedarschema", F / "policies.cedar", entities, CONFIG, account=account)


@pytest.fixture(scope="module")
def plan(toolchain: Toolchain) -> LakeFormationPlan:
    return _translate(toolchain)


# --------------------------------------------------------------------------- config


def test_session_declaration_for_lint() -> None:
    d = session_declaration(CONFIG)
    assert d is not None
    principal, types, sources = d
    assert principal == "User" and {"Table", "Column"} <= types
    assert sources == {"department": IDP, "clearance": IDP, "pii_access": IDP}
    no_source = CONFIG.replace(f'  clearance: {{source: "{IDP}"}}\n', "  clearance: {}\n")
    assert "clearance" not in (session_declaration(no_source) or ("", frozenset(), {}))[2]
    assert session_declaration("principal_type: User\n") is None


@pytest.mark.toolchain
def test_role_config_loads(schema_json: dict[str, Any]) -> None:
    cfg = load_config(CONFIG, schema_json)
    assert (cfg.role_type, cfg.subject_type) == ("Role", "Role")
    assert cfg.scope("sales_analyst") == 'principal in Role::"sales_analyst"'
    assert cfg.arn("sales_analyst") == "arn:aws:iam::111122223333:role/sales_analyst"
    assert dict(cfg.session_tags) == {"department": IDP, "clearance": IDP, "pii_access": IDP}


@pytest.mark.toolchain
@pytest.mark.parametrize(
    ("old", "new", "why"),
    [
        ("role_type: Role\n", "", "session_tags needs role_type"),
        (f'  clearance: {{source: "{IDP}"}}\n', "  clearance: {}\n", "`source` is required"),
        (f'  clearance: {{source: "{IDP}"}}\n', '  clearance: {source: "  "}\n', "`source` is required"),
        (f'  clearance: {{source: "{IDP}"}}\n', f'  emp_id: {{source: "{IDP}"}}\n', "no attribute 'emp_id'"),
        ("role_type: Role\n", "role_type: Database\n", "member of Database only"),
        ("role_type: Role\n", "role_type: Nope\n", "must be in the schema"),
    ],
)  # fmt: skip
def test_role_config_refusals(schema_json: dict[str, Any], old: str, new: str, why: str) -> None:
    assert old in CONFIG
    with pytest.raises(LakeFormationError, match=why):
        load_config(CONFIG.replace(old, new), schema_json)


@pytest.mark.toolchain
def test_nested_roles_are_refused(schema_json: dict[str, Any]) -> None:
    nested = json.loads(json.dumps(schema_json))
    nested[""]["entityTypes"]["Role"]["memberOfTypes"] = ["Role"]
    with pytest.raises(LakeFormationError, match="must not be a member"):
        load_config(CONFIG, nested)


# --------------------------------------------------------------------------- translation and I6


@pytest.mark.toolchain
def test_two_users_sharing_a_role_prove(plan: LakeFormationPlan) -> None:
    assert plan.i6 is ProofStatus.PROVED and plan.i6_failing == []
    assert {g.principal for g in plan.grants} == {"sales_analyst", "finance_analyst"}  # roles, not users
    assert plan.completeness is not None and plan.completeness["lf_allows_source_denies"] == []
    assert "principal in Role::" in plan.model and 'User::"alice"' not in plan.bindings
    assert 'principal in Role::"finance_analyst" && principal in Role::"sales_analyst"' in plan.bindings


@pytest.mark.toolchain
def test_only_attribute_free_access_is_granted(plan: LakeFormationPlan) -> None:
    sales_read = [
        dict(g.expression) for g in plan.grants if (g.principal, g.action) == ("sales_analyst", "read")
    ]
    assert sales_read == [{"domain": ("sales", "finance"), "classification": ("public",), "pii": ("false",)}]
    fin = [dict(g.expression) for g in plan.grants if (g.principal, g.action) == ("finance_analyst", "read")]
    assert {"domain": ("finance",), "classification": ("public", "internal"), "pii": ("false",)} in fin
    for g in plan.grants:  # traceability: rules that hold for every session-tag value
        if g.principal == "sales_analyst":
            assert set(g.source_rules) == {"PUB.table", "PUB.column"}
    gap = next(x for x in plan.gaps if x.startswith('Role::"sales_analyst" read'))
    assert "clearance" in gap and "department" in gap and "pii_access" in gap


@pytest.mark.toolchain
def test_proof_covers_every_session_tag_value_not_just_fixtures(toolchain: Toolchain, tmp_path: Path) -> None:
    """Every fixture user of sales_analyst may read the sales data an S3 bypass
    exposes, so the snapshot check sees nothing; I6 still refutes it."""
    ents = json.loads((F / "entities.json").read_text())
    for e in ents:
        if e["uid"] == {"type": "User", "id": "bob"}:
            e["attrs"] = {
                "department": {"__entity": {"type": "Department", "id": "sales"}},
                "clearance": 2,
                "pii_access": True,
            }
    f = tmp_path / "entities.json"
    f.write_text(json.dumps(ents))
    p = _translate(toolchain, f, AccountState.load("s3_access: {sales_analyst: [sales]}\n"))
    assert p.completeness is not None and p.completeness["lf_allows_source_denies"] == []
    assert p.i6 is ProofStatus.REFUTED
    assert any(x.startswith('User Action::"read"') for x in p.i6_failing)


# --------------------------------------------------------------------------- lint L8 and the report


@pytest.mark.toolchain
def test_lint_l8_requires_a_declared_source(toolchain: Toolchain, tmp_path: Path) -> None:
    ok = lint(
        toolchain,
        F / "schema.cedarschema",
        F / "policies.cedar",
        cfg=LintConfig(session=session_tags(CONFIG)),
    )
    assert not [x for x in ok if x.finding.code == "L8"]
    undeclared = CONFIG.replace(f'  clearance: {{source: "{IDP}"}}\n', "  clearance: {}\n")
    got = lint(
        toolchain,
        F / "schema.cedarschema",
        F / "policies.cedar",
        cfg=LintConfig(session=session_tags(undeclared)),
    )
    l8 = sorted(
        (x.finding.subject, x.finding.severity, x.finding.hole_class) for x in got if x.finding.code == "L8"
    )
    assert l8 == [("SALES.column", "error", "8a.10"), ("SALES.table", "error", "8a.10")]
    cfg = tmp_path / "lf.yaml"
    cfg.write_text(undeclared)
    args = [
        "lint",
        "cedar",
        "--schema",
        str(F / "schema.cedarschema"),
        "--policies",
        str(F / "policies.cedar"),
    ]
    assert main([*args, "--lakeformation-config", str(cfg)]) == 1
    assert main([*args, "--lakeformation-config", str(F / "lakeformation.yaml")]) == 0


@pytest.mark.toolchain
def test_report_lists_the_session_tag_assumption(toolchain: Toolchain, tmp_path: Path) -> None:
    r = generate(toolchain, load_report_config(F / "authztools.yaml"), tmp_path / "out")
    assumptions: list[dict[str, Any]] = r["assumptions"]
    a = next(x for x in assumptions if x["id"] == "T-LF-SESSION.aws-lf")
    assert str(a["statement"]).startswith("Session tags come only from the trusted IdP")
    i6 = next(p for p in r["properties"] if p["id"] == "I6.aws-lf")
    assert i6["result"] == "holds" and "T-LF-SESSION.aws-lf" in i6["assumptions"]
    gaps = r["targets"][0]["completeness"]["gaps"]
    assert {g["rule"] for g in gaps} == {"SALES.table", "SALES.column"}

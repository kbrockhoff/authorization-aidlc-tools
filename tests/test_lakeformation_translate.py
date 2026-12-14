"""Lake Formation translator with the I6 check (authztools-hh7)."""

from __future__ import annotations

import itertools
import json
from pathlib import Path
from typing import Any

import pytest

from authztools.cli import EXIT_REFUSED, EXIT_UNSOUND, main
from authztools.toolchain import ProofStatus, Toolchain
from authztools.translate.lakeformation.config import LakeFormationError, load_config
from authztools.translate.lakeformation.translator import AccountState, LakeFormationPlan, pack, translate
from golden_cases import REPO

R = REPO / "tests" / "fixtures" / "reference"
SCHEMA_JSON: dict[str, Any] = json.loads((R / "schema.json").read_text())
CONFIG = (R / "lakeformation.yaml").read_text()


# --------------------------------------------------------------------------- packing (offline)


@pytest.mark.parametrize(
    "points",
    [
        {("a", "x", "1"), ("a", "y", "1"), ("b", "x", "1"), ("b", "y", "1")},  # one box
        {("a", "x", "1"), ("a", "y", "2"), ("b", "x", "1")},  # needs splitting
        {("a", "x", "1")},
        set(itertools.product("abc", "xy", "12")) - {("c", "y", "2")},
    ],
)
def test_pack_is_an_exact_cover(points: set[tuple[str, ...]]) -> None:
    keys = ["k1", "k2", "k3"]
    covered: set[tuple[str, ...]] = set()
    for box in pack(points, keys):
        covered |= set(itertools.product(*(box[k] for k in keys)))
    assert covered == points


def test_pack_merges_equal_remainders() -> None:
    boxes = pack({("a", "x"), ("b", "x"), ("c", "y")}, ["k1", "k2"])
    assert sorted((b["k1"], b["k2"]) for b in boxes) == [(["a", "b"], ["x"]), (["c"], ["y"])]


# --------------------------------------------------------------------------- config (offline)


def test_reference_config_loads() -> None:
    cfg = load_config(CONFIG, SCHEMA_JSON)
    assert [(t.key, t.level, t.kind) for t in cfg.tags] == [
        ("domain", "database", "enum"),
        ("classification", "table", "rank"),
        ("row_filtered", "table", "has"),
        ("pii", "column", "bool"),
    ]
    assert cfg.row_values == ("US", "EU", "ALL") and cfg.arn("x") == "arn:aws:iam::111122223333:role/x"


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        (
            ("  pii: {level: column, attribute: pii, default: false}\n", ""),
            "Column.pii is neither",
        ),
        (
            ("attribute: pii, default: false", "attribute: pii, default: maybe"),
            "default 'maybe' is not one of",
        ),
        (("    values: {public: 0, internal: 1, confidential: 2}\n", ""), "a Long attribute needs `values"),
        (("attribute: region ", "attribute: table "), "enum attribute of Row"),
        (
            ("  write: [INSERT, DELETE]\n", "  crm___lookup_customer: [SELECT]\n"),
            "must apply to Table",
        ),
        (
            ("{level: database, attribute: domain}", "{level: database, attribute: nope}"),
            "no attribute",
        ),
    ],
)
def test_config_refuses_what_lf_cannot_express(edit: tuple[str, str], message: str) -> None:
    assert edit[0] in CONFIG
    with pytest.raises(LakeFormationError, match=message):
        load_config(CONFIG.replace(*edit), SCHEMA_JSON)


@pytest.mark.parametrize(
    ("old", "new", "why"),
    [
        ("role/{id}", "role/shared", "must contain \\{id\\}"),
        ("  describe: [DESCRIBE]\n", "  describe: [DESCRIBE, SELECT]\n", "both map to LF permission SELECT"),
    ],
)  # fmt: skip
def test_config_refuses_principal_collapse_and_permission_overlap(old: str, new: str, why: str) -> None:
    """Review fixes (PR #5)."""
    assert old in CONFIG
    with pytest.raises(LakeFormationError, match=why):
        load_config(CONFIG.replace(old, new), SCHEMA_JSON)


@pytest.mark.parametrize(
    "text",
    ["iam_allowed_principals: sales\n", "s3_access: {data_engineer: hr}\n", "- sales\n", "s3_access: [x]\n"],
)
def test_malformed_account_state_is_an_error_not_absent(text: str) -> None:
    with pytest.raises(LakeFormationError):
        AccountState.load(text)


def test_account_state() -> None:
    a = AccountState.load((R / "defects" / "Y2" / "account.yaml").read_text())
    assert a.s3_access == {"data_engineer": ("hr",)} and a.iam_allowed_principals == ()
    with pytest.raises(LakeFormationError, match="unknown account state keys"):
        AccountState.load("ram_shares: [x]\n")


# --------------------------------------------------------------------------- real toolchain


def _translate(
    tc: Toolchain, account: AccountState | None = None, policies: Path = R / "policies.cedar"
) -> LakeFormationPlan:
    return translate(tc, R / "schema.cedarschema", policies, R / "entities.json", CONFIG, account=account)


@pytest.fixture(scope="module")
def plan(toolchain: Toolchain) -> LakeFormationPlan:
    return _translate(toolchain)


@pytest.mark.toolchain
def test_reference_translates_and_i6_is_proved(plan: LakeFormationPlan) -> None:
    assert plan.i6 is ProofStatus.PROVED and plan.i6_failing == []
    assert plan.completeness is not None and plan.completeness["requests"] == 518
    assert plan.completeness["source_allows_lf_denies"] == plan.completeness["lf_allows_source_denies"] == []
    assert (len(plan.grants), len(plan.filters), plan.gaps) == (25, 5, [])  # as the spike's plan


@pytest.mark.toolchain
def test_plan_json(plan: LakeFormationPlan, tmp_path: Path) -> None:
    plan.write(tmp_path)
    p = json.loads((tmp_path / "lf-plan.json").read_text())
    assert p["format"] == "authztools/lakeformation-plan/1" and p["I6"]["status"] == "proved"
    assert {"resource": {"TableWithColumns": "sales.customers.email"}, "tags": {"pii": "true"}} in p[
        "tag_assignments"
    ]
    assert {"resource": {"Database": "hr"}, "tags": {"domain": "hr", "pii": "false"}} in p["tag_assignments"]
    assert all(not g["grantable"] for g in p["grants"])
    for g in p["grants"]:  # every key stays, so untagged resources never match (8a.5)
        assert [e["TagKey"] for e in g["resource"]["LFTagPolicy"]["Expression"]][:3] == [
            "domain", "classification", "row_filtered",
        ]  # fmt: skip
    us = next(f for f in p["data_cells_filters"] if f["Name"] == "orders__sales_analyst_us")
    assert us["RowFilter"]["FilterExpression"] == "region IN ('US')" and us["DatabaseName"] == "sales"
    assert (tmp_path / "lf_model.cedar").is_file() and (tmp_path / "lf_bindings.cedar").is_file()


@pytest.mark.toolchain
def test_contractor_never_gets_confidential_or_pii(plan: LakeFormationPlan) -> None:
    for g in plan.grants:
        e = dict(g.expression)
        if g.principal == "sales_contractor":
            assert "confidential" not in e["classification"]
        if g.principal != "hr_partner" and g.action == "read":  # P3: only hr_partner has pii_access
            assert e["pii"] == ("false",)


@pytest.mark.toolchain
def test_translation_report(plan: LakeFormationPlan) -> None:
    status = {r["rule"]: r["status"] for r in plan.report}
    assert status["P1.table"] == status["P3"] == status["P7"] == "translated"
    assert not {"A1", "A2.sales", "A3", "P6.agent"} & set(status)  # agent plane: not LF's


@pytest.mark.toolchain
@pytest.mark.parametrize(("defect", "principal"), [("Y1", 'User::""'), ("Y2", 'User::"data_engineer"')])
def test_seeded_target_defects_are_refuted(toolchain: Toolchain, defect: str, principal: str) -> None:
    acct = AccountState.load((R / "defects" / defect / "account.yaml").read_text())
    p = _translate(toolchain, acct)
    assert p.i6 is ProofStatus.REFUTED
    assert any(f.startswith('User Action::"read" Column refuted: ' + principal) for f in p.i6_failing)
    assert p.completeness is not None and p.completeness["lf_allows_source_denies"]


@pytest.mark.toolchain
def test_refuses_a_policy_naming_a_catalog_resource(toolchain: Toolchain, tmp_path: Path) -> None:
    pol = tmp_path / "p.cedar"
    pol.write_text(
        (R / "policies.cedar").read_text()
        + '\n@id("X")\npermit (principal, action == Action::"read", resource == Table::"hr.employees");\n'
    )
    with pytest.raises(LakeFormationError, match="names catalog resource"):
        _translate(toolchain, policies=pol)


@pytest.mark.toolchain
def test_cli(toolchain: Toolchain, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    del toolchain
    base = ["translate", "lakeformation", "--schema", str(R / "schema.cedarschema"), "--policies",
            str(R / "policies.cedar"), "--entities", str(R / "entities.json")]  # fmt: skip
    assert main([*base, "--config", str(R / "lakeformation.yaml"), "--out", str(tmp_path / "ok")]) == 0
    assert "I6 (LF model + bindings => source): proved" in capsys.readouterr().out
    y1 = ["--account-state", str(R / "defects" / "Y1" / "account.yaml")]
    assert (
        main([*base, "--config", str(R / "lakeformation.yaml"), "--out", str(tmp_path / "y1"), *y1])
        == EXIT_UNSOUND
    )
    bad = tmp_path / "bad.yaml"
    bad.write_text(CONFIG.replace("  pii: {level: column, attribute: pii, default: false}\n", ""))
    assert main([*base, "--config", str(bad), "--out", str(tmp_path / "bad")]) == EXIT_REFUSED

"""Google Agent Gateway translator, accept and role-class modes (authztools-emn; ADR-0002 decision 1)."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from authztools.cli import EXIT_REFUSED, main
from authztools.toolchain import Toolchain
from authztools.translate.google.translator import (
    GoogleError,
    GooglePlan,
    UapRule,
    check_soundness,
    translate,
)
from golden_cases import REPO

pytestmark = pytest.mark.toolchain

R = REPO / "tests" / "fixtures" / "reference"
CONFIG = (R / "google.yaml").read_text()
ACCEPT = CONFIG.replace("mode: role-class", "mode: accept")


def _plan(tc: Toolchain, config: str = CONFIG) -> GooglePlan:
    return translate(tc, R / "schema.cedarschema", R / "policies.cedar", R / "entities.json", config)


@pytest.fixture(scope="module")
def role_class(toolchain: Toolchain) -> GooglePlan:
    return _plan(toolchain)


def _check(tc: Toolchain, plan: GooglePlan) -> dict[str, object]:
    return check_soundness(tc, plan, tc.cedar.translate_schema(R / "schema.cedarschema"),
                           R / "policies.cedar", R / "entities.json")  # fmt: skip


def _status(plan: GooglePlan) -> dict[str, str]:
    return {r["rule"]: r["status"] for r in plan.report}


def test_role_class_mode_enforces_A0_A1(role_class: GooglePlan) -> None:
    allows = [r for r in role_class.rules if r.effect == "ALLOW"]
    assert [(r.principals, r.tool_names) for r in allows] == [
        ((role_class.config.classes[0].identity,), ("lookup_customer",))  # sales only
    ]
    assert _status(role_class)["A1"] == "translated"
    # The contractors class is never granted lookup: P6.agent denies its member.
    assert not any(c.identity in r.principals for r in allows for c in role_class.config.classes[1:])


def test_A2_stays_untranslatable(role_class: GooglePlan) -> None:
    un = {r["rule"]: r for r in role_class.to_json()["untranslatable"]}
    assert set(un) == {"A2.sales", "A2.finance"}
    assert all(r["acknowledged"] and "tool arguments" in r["reason"] for r in un.values())


def test_destructive_tools_denied_by_annotation_and_name(role_class: GooglePlan) -> None:
    denies = [r for r in role_class.rules if r.effect == "DENY"]
    assert {r.annotation for r in denies} == {"destructive_hint", None}
    assert any(r.tool_names == ("delete_customer",) for r in denies)


def test_soundness_checked_and_binding_in_trust_base(role_class: GooglePlan) -> None:
    assert role_class.i6 is not None and role_class.i6["status"] == "proved"
    assert role_class.i6["requests"] == 42  # 7 users x 6 tools, sentinels included
    bindings = [t["text"] for t in role_class.trust_base() if t["kind"] == "data-binding"]
    assert any("sales_analyst_us" in b and "crm-assistant-sales" in b for b in bindings)
    assert any("default agent identity" in b for b in bindings)


def test_accept_mode_allows_nothing_user_dependent(toolchain: Toolchain) -> None:
    p = _plan(toolchain, ACCEPT)
    assert [r for r in p.rules if r.effect == "ALLOW"] == []
    assert _status(p)["A1"] == "untranslatable" and _status(p)["P6.agent"] == "translated"
    assert p.i6 is not None and p.i6["status"] == "proved" and p.i6["completeness_gaps"] == 2
    assert not any(t["kind"] == "data-binding" for t in p.trust_base())


def test_Y4_unscoped_allow_is_refuted(toolchain: Toolchain, role_class: GooglePlan) -> None:
    """Seeded target defect: an ALLOW for every agent with no tool condition."""
    tools = ("lookup_customer", "issue_refund", "delete_customer", "future_tool")
    y4 = replace(role_class, rules=[*role_class.rules,
                 UapRule("[Y4] allow crm", "ALLOW", (role_class.config.all_agents,), tools)])  # fmt: skip
    res = _check(toolchain, y4)
    assert res["status"] == "refuted"


def test_Y5_dry_run_binding_is_refuted(toolchain: Toolchain, role_class: GooglePlan) -> None:
    """Seeded target defect: the policy binding left in DRY_RUN enforces nothing."""
    assert _check(toolchain, replace(role_class, enforcement_mode="DRY_RUN"))["status"] == "refuted"


@pytest.mark.parametrize(
    ("old", "new", "msg"),
    [
        ("members: [finance_analyst]", "members: [sales_analyst_us]", "routing must be unambiguous"),
        ("members: [finance_analyst]", "members: [nobody]", "not in the entity snapshot"),
        ("mode: role-class", "mode: magic", "mode must be one of"),
    ],
)
def test_config_errors(toolchain: Toolchain, old: str, new: str, msg: str) -> None:
    with pytest.raises(GoogleError, match=msg):
        _plan(toolchain, CONFIG.replace(old, new))


def test_cli(toolchain: Toolchain, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    del toolchain
    cfg = tmp_path / "google.yaml"
    cfg.write_text(CONFIG)
    args = ["translate", "google", "--schema", str(R / "schema.cedarschema"), "--policies",
            str(R / "policies.cedar"), "--entities", str(R / "entities.json"), "--config", str(cfg),
            "--out", str(tmp_path / "plan.json")]  # fmt: skip
    assert main(args) == 0
    assert "I6 (exhaustive (snapshot), 42 requests): proved" in capsys.readouterr().out
    plan = json.loads((tmp_path / "plan.json").read_text())
    assert plan["binding"]["iamEnforcementMode"] == "ENFORCED"
    cfg.write_text(CONFIG.replace("members: [finance_analyst]", "members: [sales_analyst_us]"))
    assert main(args) == EXIT_REFUSED

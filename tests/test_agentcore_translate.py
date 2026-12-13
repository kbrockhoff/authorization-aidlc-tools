"""AgentCore translator: full output (authztools-53q)."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from authztools.cli import EXIT_REFUSED, main
from authztools.toolchain import ProofStatus, Toolchain
from authztools.translate.agentcore.translator import (
    AgentCoreError,
    AgentCoreTranslation,
    prove_i6,
    translate,
)
from golden_cases import REPO

pytestmark = pytest.mark.toolchain

R = REPO / "tests" / "fixtures" / "reference"
CONFIG = (R / "agentcore.yaml").read_text()
NS = "AgentCore::"


def _translate(tc: Toolchain, config: str = CONFIG, **kw: bool) -> AgentCoreTranslation:
    return translate(tc, R / "schema.cedarschema", R / "policies.cedar", config, **kw)


@pytest.fixture(scope="module")
def ref(toolchain: Toolchain) -> AgentCoreTranslation:
    return _translate(toolchain)


def _files(tmp: Path, t: AgentCoreTranslation, schema: str = "schema") -> tuple[Path, Path]:
    s, p = tmp / f"{schema}.json", tmp / "policies.cedar"
    s.write_text(json.dumps(t.schema if schema == "schema" else t.schema_with_sentinels))
    p.write_text(t.policies())
    return s, p


def test_agent_rules_translate_and_validate(
    ref: AgentCoreTranslation, toolchain: Toolchain, tmp_path: Path
) -> None:
    assert [r.source for r in ref.rules] == ["A1", "A2.sales", "A2.finance", "A3", "P6.agent"]
    assert ref.skipped == []
    assert all(f'resource == {NS}Gateway::"{ref.config.gateway_arn}"' in r.text for r in ref.rules)
    assert all(f"principal is {NS}OAuthUser" in r.text for r in ref.rules)
    s, p = _files(tmp_path, ref)
    v = toolchain.cedar.validate(s, p)
    assert v.valid, [m for d in v.diagnostics for m in d.flatten()]


def test_claims_become_guarded_tag_tests(ref: AgentCoreTranslation) -> None:
    a1 = next(r for r in ref.rules if r.source == "A1").text
    assert 'principal.getTag("domains") like "*\\"sales\\"*"' in a1  # set claim: JSON text, quoted member
    assert 'principal.getTag("clearance") == "2"' in a1  # rank claim: clearance >= 2 over {0,1,2}
    assert 'principal.getTag("employment") != "contractor"' in a1
    assert a1.index('principal.hasTag("domains")') < a1.index('principal.getTag("domains")')  # permit guard
    p6 = next(r for r in ref.rules if r.source == "P6.agent").text
    assert 'if principal.hasTag("employment") then' in p6 and "else true" in p6  # forbid fires when missing


def test_groups_expand_to_current_tools(ref: AgentCoreTranslation) -> None:
    rules = {r.source: r for r in ref.rules}
    assert rules["A3"].tools == ["crm___delete_customer"]  # Destructive, without the sentinel
    assert rules["P6.agent"].tools == ["crm___delete_customer", "crm___lookup_customer"]


def test_A2_uses_rounding_safe_bounds(ref: AgentCoreTranslation) -> None:
    for name, bound in (("A2.sales", "500.0"), ("A2.finance", "10000.0")):
        text = next(r for r in ref.rules if r.source == name).text
        assert f'context.input.amount.lessThan(decimal("{bound}"))' in text
        assert "lessThanOrEqual" not in text


def test_I6_proved_for_every_tool_including_sentinels(ref: AgentCoreTranslation) -> None:
    assert ref.i6 is ProofStatus.PROVED and ref.i6_failing == []


def test_I4_on_the_output(ref: AgentCoreTranslation, toolchain: Toolchain, tmp_path: Path) -> None:
    s, p = _files(tmp_path, ref, "sentinels")
    for tool in ("crm___delete_customer", "crm___future_tool", "crm___future_readonly_tool",
                 "crm___future_destructive_tool"):  # fmt: skip
        env = (f"{NS}OAuthUser", f'{NS}Action::"{tool}"', f"{NS}Gateway")
        assert toolchain.cedar.always_denies(env, s, p).status is ProofStatus.PROVED, tool


def test_LIKE_mutant_is_refuted(ref: AgentCoreTranslation, toolchain: Toolchain) -> None:
    """Seeded translator bug: substring match without quotes (`*sales*` matches `presales`)."""
    like = replace(ref, rules=[replace(r, text=r.text.replace('like "*\\"sales\\"*"', 'like "*sales*"'))
                               for r in ref.rules])  # fmt: skip
    status, failing = prove_i6(toolchain, like)
    assert status is ProofStatus.REFUTED and failing == ["crm___lookup_customer: refuted"]


def test_NOGUARD_mutant_is_rejected(toolchain: Toolchain, tmp_path: Path) -> None:
    """Seeded translator bug: no hasTag guards. Strict validation rejects it, and the proof cannot
    type-check it; either way it is never a pass."""
    ng = _translate(toolchain, guards=False)
    s, p = _files(tmp_path, ng)
    v = toolchain.cedar.validate(s, p)
    assert not v.valid
    assert any("unable to guarantee safety of access to tag" in m for d in v.diagnostics for m in d.flatten())
    assert ng.i6 is not ProofStatus.PROVED


def test_unclaimed_attribute_is_folded_fail_closed(toolchain: Toolchain) -> None:
    """Without a clearance claim, A1's `clearance >= 2` cannot be tested: the permit folds to false."""
    t = _translate(toolchain, CONFIG.replace("  clearance: {kind: rank, values: [0, 1, 2]}\n", ""))
    assert "A1" not in [r.source for r in t.rules]
    assert any(rule == "A1" and "principal.clearance" in why for rule, why in t.skipped)
    assert t.i6 is ProofStatus.PROVED


@pytest.mark.parametrize(
    ("old", "new", "msg"),
    [
        ("  role: string\n", "  role: bool\n", "needs a Bool attribute"),
        ("  domains: set\n", "  domains: enum\n", "enumerated entity type"),
        ("  clearance: {kind: rank, values: [0, 1, 2]}\n", "  clearance: rank\n", "needs `values`"),
        ("  role: string\n", "  nickname: string\n", "no attribute"),
    ],
)
def test_config_errors(toolchain: Toolchain, old: str, new: str, msg: str) -> None:
    with pytest.raises(AgentCoreError, match=msg):
        _translate(toolchain, CONFIG.replace(old, new), prove=False)


def test_cli(toolchain: Toolchain, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    del toolchain
    args = ["translate", "agentcore", "--schema", str(R / "schema.cedarschema"), "--policies",
            str(R / "policies.cedar"), "--out", str(tmp_path / "out")]  # fmt: skip
    cfg = tmp_path / "agentcore.yaml"
    cfg.write_text(CONFIG)
    assert main([*args, "--config", str(cfg)]) == 0
    out = capsys.readouterr().out
    assert "I6 (AgentCore output + claim-encoding assumptions => source): proved" in out
    assert "bound A2.sales" in out
    assert (tmp_path / "out" / "policies" / "A2.sales.cedar").is_file()
    cfg.write_text(CONFIG.replace("  role: string\n", "  role: bool\n"))
    assert main([*args, "--config", str(cfg)]) == EXIT_REFUSED

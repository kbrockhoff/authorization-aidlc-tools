"""Rounding-safe AgentCore number bounds (authztools-c52; hole class 8b.11)."""

from __future__ import annotations

from pathlib import Path

import pytest

from authztools.cli import EXIT_UNSOUND, main
from authztools.toolchain import Decision, ProofStatus, Toolchain
from authztools.translate.agentcore.bounds import BoundsError, lint_bounds, tighten_policies
from golden_cases import REPO

pytestmark = pytest.mark.toolchain

REF = REPO / "tests" / "fixtures" / "reference"
REFUND = ("User", 'Action::"crm___issue_refund"', "Gateway")
AMOUNT = "context.input.amount"


def _tighten(tc: Toolchain, tmp_path: Path, text: str, exact: tuple[str, ...] = ()) -> tuple[str, list[str]]:
    src = tmp_path / "p.cedar"
    src.write_text(text)
    r = tighten_policies(tc.cedar.translate_policy(src), exact)
    cond = r.policies.split("when { ", 1)[1].rsplit(" };", 1)[0] if "when {" in r.policies else "true"
    return cond, [f.leaf for f in r.foldings]


def _rule(effect: str, cond: str) -> str:
    return f'@id("r")\n{effect} (principal, action, resource) when {{ {cond} }};\n'


@pytest.mark.parametrize(
    ("effect", "source", "emitted"),
    [
        ("permit", "lessThan", "lessThan"),
        ("permit", "lessThanOrEqual", "lessThan"),
        ("permit", "greaterThan", "greaterThan"),
        ("permit", "greaterThanOrEqual", "greaterThan"),
        ("forbid", "lessThan", "lessThanOrEqual"),
        ("forbid", "lessThanOrEqual", "lessThanOrEqual"),
        ("forbid", "greaterThan", "greaterThanOrEqual"),
        ("forbid", "greaterThanOrEqual", "greaterThanOrEqual"),
    ],
)
def test_bound_table(toolchain: Toolchain, tmp_path: Path, effect: str, source: str, emitted: str) -> None:
    cond, _ = _tighten(toolchain, tmp_path, _rule(effect, f'{AMOUNT}.{source}(decimal("5.0"))'))
    assert cond == f'{AMOUNT}.{emitted}(decimal("5.0"))'


def test_negation_is_normalised_before_the_table(toolchain: Toolchain, tmp_path: Path) -> None:
    """PR #2 note: permit `!(x <= c)` is `x > c` -> `q > c`, never `!(q < c)` (which allows x = c)."""
    cond, _ = _tighten(toolchain, tmp_path, _rule("permit", f'!({AMOUNT}.lessThanOrEqual(decimal("5.0")))'))
    assert cond == f'{AMOUNT}.greaterThan(decimal("5.0"))'
    cond, _ = _tighten(
        toolchain,
        tmp_path,
        _rule("permit", f'!(context.input has amount && {AMOUNT}.greaterThanOrEqual(decimal("5.0")))'),
    )
    assert cond == f'(!((context.input has amount)) || {AMOUNT}.lessThan(decimal("5.0")))'


def test_mirrored_literal(toolchain: Toolchain, tmp_path: Path) -> None:
    cond, _ = _tighten(toolchain, tmp_path, _rule("permit", f'decimal("5.0").greaterThanOrEqual({AMOUNT})'))
    assert cond == f'{AMOUNT}.lessThan(decimal("5.0"))'  # 5.0 >= x  is  x <= 5.0


def test_exact_equality_is_folded_fail_closed(toolchain: Toolchain, tmp_path: Path) -> None:
    cond, folded = _tighten(
        toolchain, tmp_path, _rule("permit", f'principal.pii_access && {AMOUNT} == decimal("5.0")')
    )
    assert (cond, len(folded)) == ("false", 1)
    cond, folded = _tighten(toolchain, tmp_path, _rule("forbid", f'{AMOUNT} != decimal("5.0")'))
    assert (cond, len(folded)) == ("true", 1)
    cond, folded = _tighten(toolchain, tmp_path, _rule("forbid", f'{AMOUNT} == decimal("5.0")'))
    assert (cond, folded) == (f'({AMOUNT} == decimal("5.0"))', [])


def test_out_of_range_bound_is_rejected(toolchain: Toolchain, tmp_path: Path) -> None:
    with pytest.raises(BoundsError, match="2\\^39"):
        _tighten(toolchain, tmp_path, _rule("permit", f'{AMOUNT}.lessThan(decimal("600000000000.0"))'))


def test_unnormalisable_comparison_is_rejected(toolchain: Toolchain, tmp_path: Path) -> None:
    text = _rule("permit", f'if {AMOUNT}.lessThan(decimal("5.0")) then true else false')
    with pytest.raises(BoundsError, match="cannot make"):
        _tighten(toolchain, tmp_path, text)


def test_exact_mode_keeps_comparisons(toolchain: Toolchain, tmp_path: Path) -> None:
    cond, _ = _tighten(
        toolchain, tmp_path, _rule("permit", f'{AMOUNT}.lessThanOrEqual(decimal("5.0"))'), ("amount",)
    )
    assert cond == f'{AMOUNT}.lessThanOrEqual(decimal("5.0"))'


# --------------------------------------------------------------------------- reference policy


@pytest.fixture
def tightened(toolchain: Toolchain, tmp_path: Path) -> Path:
    r = tighten_policies(toolchain.cedar.translate_policy(REF / "policies.cedar"))
    out = tmp_path / "tightened.cedar"
    out.write_text(r.policies)
    return out


def test_A2_uses_lessThan_by_default(toolchain: Toolchain) -> None:
    r = tighten_policies(toolchain.cedar.translate_policy(REF / "policies.cedar"))
    assert [(c.rule, c.emitted) for c in r.changes] == [
        ("A2.sales", f'{AMOUNT}.lessThan(decimal("500.0"))'),
        ("A2.finance", f'{AMOUNT}.lessThan(decimal("10000.0"))'),
    ]
    assert all(c.gap and "is denied, including" in c.gap for c in r.changes)


def test_tightened_set_validates_and_implies_the_source(toolchain: Toolchain, tightened: Path) -> None:
    assert toolchain.cedar.validate(REF / "schema.cedarschema", tightened).valid
    proof = toolchain.cedar.implies(REFUND, REF / "schema.cedarschema", tightened, REF / "policies.cedar")
    assert proof.status is ProofStatus.PROVED


def _t010(tc: Toolchain, policies: Path) -> Decision:
    """T-010: a sales analyst refunds exactly 500 (allowed by the source: inclusive bound)."""
    ctx = {"input": {"order_id": "O-1", "amount": {"__extn": {"fn": "decimal", "arg": "500.0"}}}}
    principal, action = 'User::"sales_analyst_us"', 'Action::"crm___issue_refund"'
    schema = REF / "schema.cedarschema"
    r = tc.cedar.authorize(
        policies, REF / "entities.json", principal, action, 'Gateway::"crm"', ctx, schema=schema
    )
    return r.decision


def test_T010_is_a_completeness_gap_unless_exact(
    toolchain: Toolchain, tightened: Path, tmp_path: Path
) -> None:
    assert _t010(toolchain, REF / "policies.cedar") is Decision.ALLOW
    assert _t010(toolchain, tightened) is Decision.DENY  # reported gap, never a hole
    r = tighten_policies(toolchain.cedar.translate_policy(REF / "policies.cedar"), exact=["amount"])
    assert r.changes == [] and r.exact_assumed == {"amount"}
    exact = tmp_path / "exact.cedar"
    exact.write_text(r.policies)
    assert _t010(toolchain, exact) is Decision.ALLOW


def test_8b11_seeded_defect_is_detected(toolchain: Toolchain, tightened: Path) -> None:
    """The untightened A2 (the seeded defect) passes the SymCC proof, which models exact decimals;
    only the rounding-aware lint sees it."""
    naive = REF / "policies.cedar"
    assert (
        toolchain.cedar.implies(REFUND, REF / "schema.cedarschema", naive, naive).status is ProofStatus.PROVED
    )
    findings = lint_bounds(toolchain.cedar.translate_policy(naive))
    assert [(f.code, f.rule) for f in findings] == [("AC-BOUND-1", "A2.sales"), ("AC-BOUND-1", "A2.finance")]
    assert lint_bounds(toolchain.cedar.translate_policy(tightened)) == []
    assert lint_bounds(toolchain.cedar.translate_policy(naive), exact=["amount"]) == []


def test_cli(capsys: pytest.CaptureFixture[str], toolchain: Toolchain, tightened: Path) -> None:
    del toolchain
    assert main(["lint", "agentcore-bounds", str(REF / "policies.cedar")]) == EXIT_UNSOUND
    assert "AC-BOUND-1 [A2.sales]" in capsys.readouterr().out
    assert main(["lint", "agentcore-bounds", str(tightened)]) == 0
    assert main(["lint", "agentcore-bounds", str(REF / "policies.cedar"), "--exact", "amount"]) == 0

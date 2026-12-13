"""Dogwood temporal-profile lint (authztools-3z7)."""

from __future__ import annotations

from pathlib import Path

import pytest

from authztools.cli import EXIT_UNSOUND, main
from authztools.lint.dogwood import lint_file
from authztools.lint.dogwood.temporal import (
    And,
    Comparison,
    Count,
    Exists,
    Formerly,
    Lit,
    Not,
    Predicate,
    Since,
    TemporalSyntaxError,
    Tp,
    parse_condition,
)
from authztools.toolchain import Toolchain
from golden_cases import REPO

P = 'Action::"a"::request{}'
REF = REPO / "tests" / "fixtures" / "reference" / "policies.dw"
TP1 = REPO / "tests" / "fixtures" / "dogwood" / "TP1.dw"


# --------------------------------------------------------------------------- parser (offline)


def test_formerly_takes_an_atom_so_tp_falls_outside() -> None:
    """The DW-TP-1 trap: `formerly within W P && tp(t)` is `(formerly within W P) && tp(t)`."""
    c = parse_condition(f"formerly within 5m {P} && tp(t)")
    assert isinstance(c, And) and isinstance(c.parts[0], Formerly) and isinstance(c.parts[1], Tp)
    c = parse_condition(f"formerly within 5m ({P} && tp(t))")
    assert isinstance(c, Formerly) and isinstance(c.body, And)


def test_negation_binds_tighter_than_and_and_since() -> None:
    c = parse_condition(f"!formerly within 1h {P} && {P}")
    assert isinstance(c, And) and isinstance(c.parts[0], Not) and isinstance(c.parts[1], Predicate)
    c = parse_condition(f"!{P} since within 1h {P}")
    assert isinstance(c, Since) and isinstance(c.left, Not)


def test_exists_scopes_maximally_right() -> None:
    c = parse_condition(
        f"exists (n: Long). (count for (t: Timepoint). where formerly within 1h ({P} && tp(t))) == n && n > 3"
    )
    assert isinstance(c, Exists) and isinstance(c.body, And)
    assert isinstance(c.body.parts[0], Comparison) and isinstance(c.body.parts[0].left, Count)


def test_keywords_need_a_word_boundary() -> None:
    c = parse_condition("counter > 1")  # an identifier, not `count`
    assert isinstance(c, Comparison) and isinstance(c.left, Lit) and c.left.value == "counter"
    with pytest.raises(TemporalSyntaxError):
        parse_condition(f"formerlywithin 1h {P}")


def test_syntax_errors_are_reported_with_offset() -> None:
    with pytest.raises(TemporalSyntaxError) as e:
        parse_condition(f"formerly within 1x {P}")
    assert e.value.offset > 0


# --------------------------------------------------------------------------- rules (live)
# Dogwood checks validity first, so every case must be valid Dogwood.


def _lint(tc: Toolchain, tmp_path: Path, text: str) -> list[tuple[str, str | None]]:
    f = tmp_path / "p.dw"
    f.write_text(text)
    return sorted((x.code, x.policy) for x in lint_file(tc, f))


@pytest.mark.toolchain
def test_reference_policy(toolchain: Toolchain) -> None:
    got = sorted((f.code, f.policy) for f in lint_file(toolchain, REF))
    assert got == [
        ("DW-SESSION-0", "A2.refund.finance"),
        ("DW-SESSION-0", "A2.refund.sales"),
        ("DW-SESSION-1", "T2.refund.rate"),  # rate cap: lifted by a new session id
        ("DW-SESSION-1", "T3.refund.budget"),  # budget cap: likewise
    ]


@pytest.mark.toolchain
def test_seeded_defect_TP1_is_caught(toolchain: Toolchain) -> None:
    tp = [(f.policy, f.line) for f in lint_file(toolchain, TP1) if f.code == "DW-TP-1"]
    assert tp == [("T2.refund.rate", 47), ("T3.refund.budget", 57)]


@pytest.mark.toolchain
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f'@id("u") permit (principal, action, resource) unless temporal {{ formerly within 1h {P} }};',
         [("DW-POL-1", "u"), ("DW-SESSION-1", "u")]),
        (f'@id("e") permit (principal, action, resource) when {{ context.x && '
         f'temporal {{ formerly within 1h {P} }} }};',
         [("DW-POL-1", "e")]),
        (f'@id("n") permit (principal, action, resource) when temporal {{ !formerly within 1h {P} }};',
         [("DW-POL-1", "n"), ("DW-SESSION-1", "n")]),
        (f'@id("p") permit (principal, action, resource) when temporal {{ previous within 1h {P} }};',
         [("DW-PROFILE-1", "p"), ("DW-SESSION-1", "p")]),
        (f'@id("q") forbid (principal, action, resource) when temporal {{ formerly within 1h {P} && '
         f'formerly within 2h {P} && formerly within 3h {P} && formerly within 4h {P} }};',
         [("DW-QUOTA-1", "q"), ("DW-SESSION-1", "q")]),
        # A permit bounding history from above is reset-sensitive; one requiring it is not.
        (f'@id("lt") permit (principal, action, resource) when temporal {{ (count for (t: Timepoint). '
         f'where formerly within 1h ({P} && tp(t))) < 3 }};', [("DW-SESSION-1", "lt")]),
        (f'@id("gt") permit (principal, action, resource) when temporal {{ 0 < count for (t: Timepoint). '
         f'where formerly within 1h ({P} && tp(t)) }};', [("DW-SESSION-0", "gt")]),
        # A sum without a non-negative summand filter cannot be classified.
        ('@id("sum") forbid (principal, action, resource) when temporal { exists (s: Long). (sum a for '
         '(a: Long), (t: Timepoint). where formerly within 1h (Action::"a"::request{ input.n: a } && tp(t))) '
         '== s && s > 10 };', [("DW-SESSION-1", "sum")]),
        # A forbid that needs *absent* history: a reset only adds the forbid.
        (f'@id("down") forbid (principal, action, resource) when temporal {{ (count for (t: Timepoint). '
         f'where formerly within 1h ({P} && tp(t))) < 1 }};', [("DW-SESSION-0", "down")]),
    ],
)  # fmt: skip
def test_profile_rules(
    toolchain: Toolchain, tmp_path: Path, text: str, expected: list[tuple[str, str]]
) -> None:
    assert _lint(toolchain, tmp_path, text) == expected


@pytest.mark.toolchain
def test_dogwood_rejection_is_a_parse_finding(toolchain: Toolchain, tmp_path: Path) -> None:
    assert _lint(
        toolchain, tmp_path, "permit (principal, action, resource) when temporal { formerly ( ;"
    ) == [("DW-PARSE", None)]


@pytest.mark.toolchain
def test_cli(toolchain: Toolchain, capsys: pytest.CaptureFixture[str]) -> None:
    del toolchain
    assert main(["lint", "dogwood", str(REF)]) == 0  # notes only
    assert main(["lint", "dogwood", str(TP1)]) == EXIT_UNSOUND
    out = capsys.readouterr().out
    assert "TP1.dw:47:88: error DW-TP-1 [T2.refund.rate]" in out
    assert "DW-SESSION-0" not in out  # info findings need -v

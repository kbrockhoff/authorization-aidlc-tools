"""The adapter fails closed: anything it does not recognise is never a pass."""

from __future__ import annotations

import pytest

from authztools.toolchain import Completed, Decision, ProofStatus, ToolOutputError
from authztools.toolchain.cedar import parse_authorize, parse_symcc, parse_tpe, parse_validate
from authztools.toolchain.dogwood import parse_lower
from golden_cases import load_golden

ENV = ("User", 'Action::"read"', "Column")


def c(stdout: str = "", stderr: str = "", rc: int = 0, timed_out: bool = False) -> Completed:
    return Completed(argv=(), returncode=rc, stdout=stdout, stderr=stderr, timed_out=timed_out)


VERIFIED = "✓ Policy set 1 implies policy set 2: VERIFIED\n"
REFUTED = "✗ Policy set 1 implies policy set 2: DOES NOT HOLD\n"


def test_symcc_verified_is_proved() -> None:
    assert parse_symcc("implies", ENV, c(VERIFIED)).status is ProofStatus.PROVED


def test_symcc_does_not_hold_with_exit_0_is_refuted() -> None:
    assert parse_symcc("implies", ENV, c(REFUTED)).status is ProofStatus.REFUTED


@pytest.mark.parametrize(
    ("stdout", "stderr", "rc"),
    [
        ("", "", 0),  # nothing
        ("VERIFIED\n", "", 0),  # keyword without the verdict line
        ("note: VERIFIED\n" + VERIFIED, "", 0),  # verdict not first
        (VERIFIED, "", 1),  # non-zero exit
        (VERIFIED, "warning: something\n", 0),  # unexpected stderr
        (VERIFIED + "extra\n", "", 0),  # trailing output
        ("✓ Policy set 1 implies policy set 2: DOES NOT HOLD\n", "", 0),  # mark/text disagree
        ("✓ Policy sets are equivalent: VERIFIED\n", "", 0),  # claim of another query
        ("✓ Policy set 1 implies policy set 2: PROVED\n", "", 0),  # unknown verdict word
        ("✗ Policy set 1 implies policy set 2: UNKNOWN\n", "", 0),
    ],
)
def test_symcc_unrecognised_output_is_error(stdout: str, stderr: str, rc: int) -> None:
    r = parse_symcc("implies", ENV, c(stdout, stderr, rc))
    assert r.status is ProofStatus.ERROR
    assert not r.passed


def test_symcc_timeout_is_unknown_not_pass() -> None:
    r = parse_symcc("implies", ENV, c(VERIFIED, timed_out=True))
    assert r.status is ProofStatus.UNKNOWN
    assert not r.passed


def test_symcc_garbled_counterexample_is_error() -> None:
    r = parse_symcc("implies", ENV, c(REFUTED + "  Counterexample found:\nsomething else\n"))
    assert r.status is ProofStatus.ERROR


def test_symcc_truncated_counterexample_is_error() -> None:
    stdout = load_golden("symcc_implies_I1_refuted_seeded")["calls"][0]["stdout"]
    truncated = stdout.rsplit("]", 1)[0]
    assert parse_symcc("implies", ENV, c(stdout)).status is ProofStatus.REFUTED
    assert parse_symcc("implies", ENV, c(truncated)).status is ProofStatus.ERROR


def test_counterexample_entities_are_order_independent() -> None:
    stdout: str = load_golden("symcc_implies_I1_refuted_seeded")["calls"][0]["stdout"]
    head, rest = stdout.split("entities: [\n", 1)
    body, tail = rest.rsplit("]", 1)
    # Reverse the entity entries (each ends with a line "  ...," at depth 0).
    entries: list[list[str]] = []
    for line in body.splitlines():
        if line.startswith("  ") and not line.startswith("    ") and line != "  },":
            entries.append([line])
        else:
            entries[-1].append(line)
    shuffled = head + "entities: [\n" + "\n".join("\n".join(e) for e in reversed(entries)) + "\n]" + tail
    a = parse_symcc("implies", ENV, c(stdout)).counterexample
    b = parse_symcc("implies", ENV, c(shuffled)).counterexample
    assert a is not None and a == b


@pytest.mark.parametrize(
    ("stdout", "rc"),
    [
        ("\nALLOW\n\nnote: this decision was due to the following policies:\n  P1\n", 2),  # rc says deny
        ("\nDENY\n\nnote: no policies applied to this request\n", 0),  # rc says allow
        ("\nALLOW\n", 0),  # no note
        ("\nALLOW\n\nnote: this decision was due to the following policies:\n", 0),  # empty list
        ("\nALLOW\n\nsomething new\nnote: no policies applied to this request\n", 0),
        ("", 1),
    ],
)
def test_authorize_unrecognised_output_is_error(stdout: str, rc: int) -> None:
    assert parse_authorize(c(stdout, rc=rc)).decision is Decision.ERROR


def test_tpe_unrecognised_residual_is_error() -> None:
    out = 'UNKNOWN\nAll policy residuals:\n@id("x")\npermit(principal, action, resource) when { true }\n'
    assert parse_tpe(c(out, rc=4)).decision is Decision.ERROR


def test_tpe_decision_must_match_exit_code() -> None:
    assert parse_tpe(c("ALLOW\n", rc=4)).decision is Decision.ERROR


def test_validate_exit_0_without_pass_message_raises() -> None:
    with pytest.raises(ToolOutputError):
        parse_validate(c('{"message": "something else", "severity": "advice"}\n'))


def test_validate_unexpected_exit_code_raises() -> None:
    with pytest.raises(ToolOutputError):
        parse_validate(c("", '{"message": "boom", "severity": "error"}', rc=1))


def test_lower_changed_keys_raise() -> None:
    golden = load_golden("dogwood_lower_reference")["calls"][0]
    changed = golden["stdout"].replace('"decision_kinds"', '"decision_kind"')
    with pytest.raises(ToolOutputError, match="keys changed"):
        parse_lower(c(changed))

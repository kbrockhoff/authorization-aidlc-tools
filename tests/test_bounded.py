"""Bounded-trace verification of Dogwood temporal properties (authztools-0p7)."""

from __future__ import annotations

import random
import shutil
from pathlib import Path

import pytest

from authztools.cli import EXIT_REFUSED, EXIT_UNSOUND, main
from authztools.toolchain import Completed, Toolchain, ToolOutputError
from authztools.toolchain.cvc5 import parse_check
from authztools.toolchain.dogwood import parse_replay
from authztools.verify.bounded import (
    BoundedError,
    Event,
    Property,
    ReplaySetup,
    action_fields,
    agreement,
    build,
    confirm,
    holds_on,
    load,
    load_config,
    load_rules,
    prove,
    replay,
    to_log,
    window_seconds,
)
from dogwood_traces import DELETE, LOOKUP, REFUND, scenarios
from golden_cases import REPO

D = REPO / "tests" / "fixtures" / "dogwood"
REF = REPO / "tests" / "fixtures" / "reference" / "policies.dw"
TEXT = REF.read_text()
RATE3 = Property("rate3", "rate", REFUND, 300, 3)


def setup(
    user: str = "frank", role: str = "finance_analyst", policies: Path = D / "replay" / "policies.dw"
) -> ReplaySetup:
    attrs: dict[str, str | int] = {"id": user, "role": role}
    principal = ("AgentCore::OAuthUser", user, attrs)
    inputs: dict[str, dict[str, str | int]] = {
        LOOKUP: {"customer_id": "c1"},
        REFUND: {"order_id": "o1"},
        DELETE: {"customer_id": "c1"},  # replay rejects a nonconforming request (now an error, not a deny)
    }
    return ReplaySetup(
        policies, D / "replay" / "schema.cedarschema", principal, ("AgentCore::Gateway", "gw"), inputs
    )


def c(stdout: str = "", stderr: str = "", rc: int = 0) -> Completed:
    return Completed(argv=("x",), returncode=rc, stdout=stdout, stderr=stderr)


# --------------------------------------------------------------------------- profile (offline)


def test_rules_of_the_reference_policy() -> None:
    rules = load_rules(TEXT)
    got = {r.id: (r.effect, r.cedar, len(r.temporal)) for r in rules}
    assert got["A2.refund.sales"] == ("permit", True, 1)
    assert got["T2.refund.rate"] == ("forbid", False, 1) and got["A3.destructive"] == ("forbid", False, 0)
    assert [r.position for r in rules] == list(range(6))


@pytest.mark.parametrize(
    ("old", "new", "why"),
    [
        ("formerly within 1h", "previous within 1h", "Previous"),
        (
            f"formerly within 5m ({REFUND}::request{{}} && tp(t))",
            f"formerly within 5m {REFUND}::request{{}} && tp(t)",
            "tp\\(t\\) outside the past operator",
        ),
        ("when temporal {\n  formerly within 1h", "when guardrails {\n  formerly within 1h", "guardrails"),
    ],
)  # fmt: skip
def test_outside_the_profile_is_refused(old: str, new: str, why: str) -> None:
    assert old in TEXT
    rules = load_rules(TEXT.replace(old, new, 1)) if "guardrails" not in new else None
    with pytest.raises(BoundedError, match=why):
        if rules is None:
            load_rules(TEXT.replace(old, new, 1))
        else:
            enc = build(rules, 6, [RATE3])
            enc.define_allowed()


def test_windows_and_property_file() -> None:
    assert [window_seconds(w) for w in ("30s", "5m", "1h", "1d")] == [30, 300, 3600, 86400]
    with pytest.raises(BoundedError):
        window_seconds("5 minutes")
    cfg = load_config(D / "bounded.yaml")
    assert cfg.k == 10 and [p.id for p in cfg.properties] == ["TP-RATE", "TP-BUDGET", "TP-PREREQ"]
    assert cfg.replay is not None and cfg.replay.policies.is_file()


def test_holds_on_concrete_traces() -> None:
    ev = [Event(t, "request", REFUND, {"input.amountCents": 10}, None) for t in (0, 100, 200, 300)]
    assert not holds_on(RATE3, ev, [True] * 4)
    assert holds_on(RATE3, ev, [True, True, True, False])
    assert holds_on(RATE3, [*ev[:3], Event(301, "request", REFUND, {}, None)], [True] * 4)  # 301 - 0 > 300


# --------------------------------------------------------------------------- adapters fail closed


def test_cvc5_parser() -> None:
    assert parse_check(c("sat\n(\n(define-fun x () Int (- 4))\n(define-fun b () Bool true)\n)\n")).model == {
        "x": -4,
        "b": True,
    }
    assert parse_check(c("unsat\n")).status == "unsat"
    assert parse_check(c("", "cvc5 interrupted by timeout.", rc=134)).status == "unknown"
    for bad in (c("sat\n"), c("sat\n(\n(define-fun x () Real 1.5)\n)\n"), c("maybe\n"), c("", "boom", rc=3)):
        with pytest.raises(ToolOutputError):
            parse_check(bad)


def test_replay_parser() -> None:
    ok = (
        '{"verdicts": [{"index": 0, "timestamp": 5, "verdict": "allow", "determining_rules": [1], '
        '"errors": []}]}'
    )
    assert parse_replay(c(ok))[0].determining_rules == (1,)
    bads = ['{"verdicts": [{"index": 0}]}', '{"verdicts": [], "extra": 1}', "nope"]
    bads += [ok.replace('"allow"', '"maybe"'), ok.replace('"index": 0', '"index": 3')]
    for bad in bads:
        with pytest.raises(ToolOutputError):
            parse_replay(c(bad))


# --------------------------------------------------------------------------- proofs


@pytest.mark.toolchain
@pytest.mark.parametrize("prop", ["TP-RATE", "TP-BUDGET", "TP-PREREQ"])
def test_reference_properties_are_proved_for_ten_events(toolchain: Toolchain, prop: str) -> None:
    cfg = load_config(D / "bounded.yaml")
    p = next(x for x in cfg.properties if x.id == prop)
    r = prove(toolchain, load(REF), p, 10)
    assert (r.status, r.k) == ("proved", 10)


@pytest.mark.toolchain
def test_a_false_bound_is_refuted_and_confirmed_by_replay(toolchain: Toolchain) -> None:
    rules = load(REF)
    p = Property("rate2", "rate", REFUND, 300, 2)
    r = prove(toolchain, rules, p, 8)
    assert r.status == "refuted" and sum(1 for e in r.trace if e.allowed) >= 3
    assert confirm(toolchain, REF.read_text(), setup(), p, r.trace)


@pytest.mark.toolchain
def test_a_weakened_rate_limit_is_refuted_and_confirmed(toolchain: Toolchain, tmp_path: Path) -> None:
    weak = tmp_path / "weak.dw"
    weak.write_text((D / "replay" / "policies.dw").read_text().replace("&& n > 3", "&& n > 4"))
    rules = load(weak)
    r = prove(toolchain, rules, RATE3, 10)
    assert r.status == "refuted"
    assert confirm(toolchain, weak.read_text(), setup(policies=weak), RATE3, r.trace)


# --------------------------------------------------------------------------- agreement with dogwood replay


@pytest.mark.toolchain
@pytest.mark.parametrize("name", sorted(scenarios()))
def test_spike_traces_agree_with_replay(toolchain: Toolchain, name: str) -> None:
    t = scenarios()[name]
    s = setup(t.user, t.role)
    rules = load(s.policies)
    assert replay(toolchain, s, t.events, action_fields(rules)) == t.expect  # the spike's expected verdicts
    assert agreement(toolchain, rules, s, t.events) == []


@pytest.mark.toolchain
def test_random_boundary_traces_agree_with_replay(toolchain: Toolchain) -> None:
    """Seeded traces clustered on the 5m, 1h and 24h window edges, amounts on the bounds."""
    rng = random.Random(7)  # noqa: S311 - reproducible test data, not security
    rules = load(D / "replay" / "policies.dw")
    steps = [0, 1, 2, 10, 59, 298, 299, 300, 301, 3599, 3600, 3601, 86399, 86400, 86401]
    amounts = [0, 1, 40000, 50000, 50001, 400000, 600000, 1000000, -5]
    for _ in range(20):
        ts, ev = 0, list[Event]()
        for _ in range(rng.randint(5, 12)):
            ts += rng.choice(steps)
            if rng.random() < 0.3:
                ev.append(Event(ts, "request", LOOKUP, {}, None))
                if rng.random() < 0.8:
                    ts += 1
                    ev.append(Event(ts, "response", LOOKUP, {}, None))
            else:
                ev.append(Event(ts, "request", REFUND, {"input.amountCents": rng.choice(amounts)}, None))
        role = rng.choice(["finance_analyst", "sales_analyst_us"])
        assert agreement(toolchain, rules, setup("u", role), ev) == [], ev


# --------------------------------------------------------------------------- CLI


@pytest.mark.toolchain
def test_cli(toolchain: Toolchain, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    del toolchain
    args = ["temporal", "prove", "--properties", str(D / "bounded.yaml"), "--k", "8", "--policies"]
    assert main([*args, str(REF)]) == 0
    assert "TP-BUDGET: proved for every trace (" in capsys.readouterr().out  # unbounded (authztools-oe9)
    # weaken T2 in both the proved policy and the replay copy the config points to
    shutil.copytree(D, tmp_path / "d")
    weak_replay = tmp_path / "d" / "replay" / "policies.dw"
    weak_replay.write_text(weak_replay.read_text().replace("&& n > 3", "&& n > 4"))
    weak = tmp_path / "weak.dw"
    weak.write_text(TEXT.replace("&& n > 3", "&& n > 4"))
    cfg = [
        "temporal",
        "prove",
        "--properties",
        str(tmp_path / "d" / "bounded.yaml"),
        "--k",
        "8",
        "--policies",
    ]
    assert main([*cfg, str(weak)]) == EXIT_UNSOUND
    out = capsys.readouterr().out
    assert "TP-RATE: refuted" in out and "confirmed by dogwood replay" in out and "NOT" not in out
    # a replay policy that is not the proved one (with tags as attributes) gives no confirmation
    assert main([*args, str(weak)]) == EXIT_UNSOUND
    assert "NOT confirmed: the replay policy is not these policies" in capsys.readouterr().out
    prev = tmp_path / "prev.dw"
    prev.write_text(TEXT.replace("formerly within 1h", "previous within 1h", 1))
    assert main([*args, str(prev)]) == EXIT_REFUSED


def test_replay_verdicts_with_errors_are_refused() -> None:
    """Review fix (PR #5): a failed-closed denial is not a decision of the policy."""
    from authztools.toolchain import ReplayVerdict  # noqa: PLC0415

    class FakeDogwood:
        def replay(self, *_: object) -> tuple[ReplayVerdict, ...]:
            return (ReplayVerdict(0, 0, "deny", (), ("does not conform",)),)

    class FakeTc:
        dogwood = FakeDogwood()

    ev = [Event(0, "request", REFUND, {"input.amountCents": 1}, None)]
    with pytest.raises(BoundedError, match="evaluation errors"):
        replay(FakeTc(), setup(), ev, {})  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]


@pytest.mark.parametrize(
    ("scope", "actions", "cedar"),
    [
        ("permit (principal, action, resource)", None, False),
        (f"permit (principal, action == {REFUND}, resource)", {REFUND}, False),
        (f"permit (principal is AgentCore::OAuthUser, action == {REFUND}, resource)", {REFUND}, True),
        (
            f"permit (principal, action in [{REFUND}], resource)",
            None,
            True,
        ),  # widened: the hierarchy is not modeled
        (f"forbid (principal, action in [{REFUND}, {LOOKUP}], resource)", {REFUND, LOOKUP}, False),
        (f'forbid (principal == AgentCore::OAuthUser::"x", action == {REFUND}, resource)', {REFUND}, True),
    ],
)
def test_scopes(scope: str, actions: set[str] | None, cedar: bool) -> None:
    """Review fix (PR #5): principal/resource restrictions and `action in` are not ignored."""
    (r,) = load_rules(f'@id("x")\n{scope};')
    assert (None if r.actions is None else set(r.actions), r.cedar) == (actions, cedar)


CLAUSES = [
    ("when { true }", True),
    ("unless { false }", True),
    ("unless { true }", False),
    ("when { false }", False),
]


@pytest.mark.parametrize(("clause", "kept"), CLAUSES)
def test_constant_clauses(clause: str, kept: bool) -> None:
    """Review fix (PR #5): `unless { true }` never applies; it is not an unconditional rule."""
    rules = load_rules(f'@id("x")\nforbid (principal, action == {REFUND}, resource) {clause};')
    assert bool(rules) == kept and all(not r.cedar for r in rules)


def test_a_response_answers_the_latest_allowed_request() -> None:
    """Review fix (PR #5): the log pairs a response with the request the encoding matched."""
    trace = [
        Event(0, "request", REFUND, {"input.amountCents": 1}, True),
        Event(1, "request", REFUND, {"input.amountCents": 2}, False),
        Event(2, "response", REFUND, {"input.amountCents": 1}, None),
    ]
    log = to_log(trace, setup(), {REFUND: {"input.amountCents"}}).splitlines()
    assert 'requestId: "r0"' in log[2] and 'requestId: "r1"' in log[1]

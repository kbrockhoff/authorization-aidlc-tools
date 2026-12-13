"""Offline checks of the live AgentCore probe's decision logic (tools/probes)."""

from __future__ import annotations

import importlib.util
import json
from types import ModuleType

from golden_cases import REPO

PROBE = REPO / "tools" / "probes" / "agentcore_numbers.py"


def _probe() -> ModuleType:
    spec = importlib.util.spec_from_file_location("agentcore_numbers", PROBE)
    assert spec is not None and spec.loader is not None
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


p = _probe()


def _r(tool: str, lit: str, outcome: str) -> dict[str, object]:
    return {"tool": tool, "literal": lit, "note": "", "http": 200, "outcome": outcome}


def test_classify_fails_closed() -> None:
    assert p.classify(200, {"content": [{}]}, None) == "allow"
    denial = {"code": -32002, "message": "Tool Execution Denied: policy"}
    assert p.classify(200, {}, denial) == "deny"
    assert (
        p.classify(200, {}, {"code": -32002, "message": "Policy Evaluation Internal Failure"})
        == "inconclusive"
    )
    assert p.classify(200, {"isError": True}, None) == "inconclusive"
    assert p.classify(500, {}, None) == "inconclusive"


def test_compare_flags_every_change() -> None:
    expected = {"upper 1": "allow", "upper 2": "deny", "upper 3": "deny"}
    results = [_r("upper", "1", "allow"), _r("upper", "2", "allow"), _r("upper", "4", "deny")]
    results.append({**_r("upper", "5", "inconclusive"), "http": 502})
    problems = p.compare(results, expected)
    assert any("upper 2: DECISION CHANGED" in x for x in problems)
    assert any("upper 4: no recorded expectation" in x for x in problems)
    assert any("upper 5: inconclusive" in x for x in problems)
    assert any("upper 3: expected case was not probed" in x for x in problems)
    assert p.compare([_r("upper", "1", "allow")], {"upper 1": "allow"}) == []


def test_every_case_targets_a_declared_tool() -> None:
    tools = {t for _, t, _, _ in p.POLICIES}
    assert {t for t, _, _ in p.CASES} <= tools
    assert len({(t, lit) for t, lit, _ in p.CASES}) == len(p.CASES)


def test_recorded_decimal_behaviour_matches_the_translator_assumptions() -> None:
    """The bound table assumes: rounding (not truncation), on the double, half to even."""
    d = json.loads((REPO / "tools" / "probes" / "agentcore_numbers.expected.json").read_text())["decisions"]
    assert d["upper 10000.00009"] == "deny"  # rounding, not truncation
    assert d["upper 10000.00001"] == "allow"  # rounds down to the bound: why permits need lessThan
    assert d["upper 10000.0000499999999999"] == "deny"  # rounding works on the double
    assert d["tieeven 0.03125"] == "allow" and d["tieeven 0.09375"] == "allow"  # half to even
    assert d["upper 1e300"] == "deny"  # out of range fails closed


class _NotFound(Exception):
    pass


class _FakeAgentCore:
    """GetPolicy reports DELETING for `polls` calls per policy, then raises ResourceNotFoundException."""

    def __init__(self, polls: dict[str, int], failed: frozenset[str] = frozenset()) -> None:
        self.polls = dict(polls)
        self.failed = failed
        self.calls = 0

    def get_policy(self, policyEngineId: str, policyId: str) -> dict[str, str]:
        del policyEngineId
        self.calls += 1
        if policyId in self.failed:
            return {"status": "DELETE_FAILED"}
        if self.polls[policyId] <= 0:
            raise _NotFound("An error occurred (ResourceNotFoundException) when calling GetPolicy")
        self.polls[policyId] -= 1
        return {"status": "DELETING"}


class _Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s


def test_teardown_waits_until_policies_are_gone() -> None:
    ac, clock = _FakeAgentCore({"p1": 3, "p2": 1}), _Clock()
    left = p.wait_policies_gone(ac, "eng", {"a": "p1", "b": "p2"}, clock=clock, sleep=clock.sleep)
    assert left == {}
    assert clock.t == 15.0  # three 5 s polls until the slower one is gone


def test_teardown_reports_policies_that_never_go() -> None:
    ac, clock = _FakeAgentCore({"p1": 1000, "p2": 0}), _Clock()
    left = p.wait_policies_gone(ac, "eng", {"a": "p1", "b": "p2"}, timeout=60, clock=clock, sleep=clock.sleep)
    assert list(left) == ["a"] and "DELETING" in left["a"]
    assert clock.t >= 60


def test_teardown_reports_failed_deletions_without_waiting() -> None:
    ac, clock = _FakeAgentCore({"p1": 0}, failed=frozenset({"p1"})), _Clock()
    left = p.wait_policies_gone(ac, "eng", {"a": "p1"}, clock=clock, sleep=clock.sleep)
    assert left == {"a": "status DELETE_FAILED"} and clock.t == 0


def test_recorded_integer_behaviour_is_exact() -> None:
    """JSON integers reach Cedar as exact Longs, so integer bounds need no tightening."""
    d = json.loads((REPO / "tools" / "probes" / "agentcore_numbers.expected.json").read_text())["decisions"]
    assert d["intbig 9007199254740993"] == "deny"  # not rounded through a double to 2^53
    assert d["intupper 10"] == "allow" and d["intupper 11"] == "deny"
    assert d["intupper 9223372036854775808"] == "deny"  # above Long max fails closed

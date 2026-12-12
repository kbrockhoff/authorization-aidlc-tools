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

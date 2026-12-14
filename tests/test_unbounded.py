"""Unbounded proofs of Dogwood trace properties by window-aggregate abstraction (authztools-oe9)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from authztools.report.run import generate, load_config
from authztools.toolchain import Toolchain
from authztools.verify.bounded import Property, ReplaySetup, load_rules, prove
from authztools.verify.bounded import load_config as load_bounded
from authztools.verify.unbounded import check_property, prove_unbounded
from golden_cases import REPO

D = REPO / "tests" / "fixtures" / "dogwood"
R = REPO / "tests" / "fixtures" / "reference"
TEXT = (R / "policies.dw").read_text()
PROPS = {p.id: p for p in load_bounded(D / "bounded.yaml").properties}

# Each mutant breaks exactly one property; the abstraction must stop proving it, and only it.
MUTANTS = {
    "T2 trips at 5": (("&& n > 3", "&& n > 4"), "TP-RATE"),
    "T2 window 1m": (("formerly within 5m", "formerly within 1m"), "TP-RATE"),
    "T3 cap doubled": (("total > 1000000", "total > 2000000"), "TP-BUDGET"),
    "T3 counts negatives": ((" && amt >= 0", ""), "TP-BUDGET"),
    "T1 window 2h": (("formerly within 1h", "formerly within 2h"), "TP-PREREQ"),
}


@pytest.mark.toolchain
@pytest.mark.parametrize("prop", sorted(PROPS))
def test_reference_properties_hold_for_every_trace(toolchain: Toolchain, prop: str) -> None:
    assert prove_unbounded(toolchain, load_rules(TEXT), PROPS[prop]).status == "proved"


@pytest.mark.toolchain
@pytest.mark.parametrize("name", sorted(MUTANTS))
def test_each_mutant_loses_exactly_its_property(toolchain: Toolchain, name: str) -> None:
    (old, new), broken = MUTANTS[name]
    assert old in TEXT
    rules = load_rules(TEXT.replace(old, new))
    got = {p: prove_unbounded(toolchain, rules, PROPS[p]).status for p in PROPS}
    assert got == {p: "unknown" if p == broken else "proved" for p in PROPS}
    # never a false proof: the bounded encoding refutes what the abstraction did not prove
    assert prove(toolchain, rules, PROPS[broken], 10).status == "refuted"


@pytest.mark.toolchain
def test_fallback_refutes_and_replay_confirms(toolchain: Toolchain, tmp_path: Path) -> None:
    weak = tmp_path / "policies.dw"
    weak.write_text((D / "replay" / "policies.dw").read_text().replace("&& n > 3", "&& n > 4"))
    attrs: dict[str, str | int] = {"id": "frank", "role": "finance_analyst"}
    inputs: dict[str, dict[str, str | int]] = {
        'AgentCore::Action::"crm___lookup_customer"': {"customer_id": "c1"},
        'AgentCore::Action::"crm___issue_refund"': {"order_id": "o1"},
    }
    principal = ("AgentCore::OAuthUser", "frank", attrs)
    setup = ReplaySetup(
        weak, D / "replay" / "schema.cedarschema", principal, ("AgentCore::Gateway", "gw"), inputs
    )
    r = check_property(
        toolchain, load_rules(weak.read_text()), PROPS["TP-RATE"], 10, setup, proved_text=weak.read_text()
    )
    assert (r.status, r.scope, r.k, r.confirmed) == ("refuted", "bounded", 10, True)
    ok = check_property(toolchain, load_rules(TEXT), PROPS["TP-RATE"], 10, setup)
    assert (ok.status, ok.scope) == ("proved", "unbounded")


@pytest.mark.toolchain
def test_report_shows_a_violated_trace_property_with_a_replayable_trace(
    toolchain: Toolchain, tmp_path: Path
) -> None:
    shutil.copytree(D, tmp_path / "dogwood")
    for f in (tmp_path / "dogwood" / "replay" / "policies.dw",):
        f.write_text(f.read_text().replace("&& n > 3", "&& n > 4"))
    weak = tmp_path / "weak.dw"
    weak.write_text(TEXT.replace("&& n > 3", "&& n > 4"))
    text = (R / "authztools.yaml").read_text()
    props = tmp_path / "dogwood" / "bounded.yaml"
    text = text.replace(
        "  policies: policies.dw\n  properties: ../dogwood/bounded.yaml",
        f"  policies: {weak}\n  properties: {props}",
    )
    cfg = R / f".tmp-temporal-{tmp_path.name}.yaml"
    cfg.write_text(text + "effective_access: false\nhygiene: false\n")
    try:
        r = generate(toolchain, load_config(cfg), tmp_path / "out")
    finally:
        cfg.unlink()
    rate = next(p for p in r["properties"] if p["id"] == "TP.TP-RATE")
    assert rate["result"] == "violated" and rate["assurance"]["level"] == "tested"
    assert rate["assurance"]["domain"]["size"] == 10
    (cx,) = rate["counterexamples"]
    assert cx["history"] and cx["reproduce"].startswith("dogwood replay")
    art = next(a for a in r["proof_artifacts"] if a["id"] == cx["id"])
    assert art["kind"] == "replay-trace" and (tmp_path / "out" / art["path"]).is_file()
    assert {"code": "property-violated", "ref": "TP.TP-RATE"} in r["verdict"]["reasons"]
    budget = next(p for p in r["properties"] if p["id"] == "TP.TP-BUDGET")
    assert (budget["result"], budget["assurance"]["level"]) == ("holds", "proof")
    assert json.dumps(r)  # serialisable


@pytest.mark.toolchain
def test_prerequisite_on_the_same_action_excludes_the_current_event(toolchain: Toolchain) -> None:
    """Review fix (PR #5): an unconditional permit has no earlier request on its first call."""
    text = '@id("p")\npermit (principal, action == AgentCore::Action::"a", resource);\n'
    prop = Property(
        "pre", "prerequisite", 'AgentCore::Action::"a"', 60, requires=('AgentCore::Action::"a"', "request")
    )
    rules = load_rules(text)
    assert prove_unbounded(toolchain, rules, prop).status == "unknown"
    assert check_property(toolchain, rules, prop, 3).status == "refuted"


@pytest.mark.toolchain
def test_the_timeout_covers_every_query(toolchain: Toolchain) -> None:
    """Review fix (PR #5): a spent budget gives unknown, without starting more solver calls."""
    r = check_property(toolchain, load_rules(TEXT), PROPS["TP-BUDGET"], 10, timeout_ms=1)
    assert r.status == "unknown"


@pytest.mark.toolchain
def test_abstraction_gaps_fall_back_to_the_bounded_encoding(toolchain: Toolchain) -> None:
    """Review fix (PR #5): a condition only the abstraction cannot express is not refused."""
    old = 'formerly within 1h AgentCore::Action::"crm___lookup_customer"::response{}'
    assert old in TEXT
    text = TEXT.replace(old, f"formerly within 1h ({old.split(' 1h ')[1]} && !(1 == 2))")
    r = check_property(toolchain, load_rules(text), PROPS["TP-PREREQ"], 6)
    assert (r.status, r.scope) == ("proved", "bounded")

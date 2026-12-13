"""Counterexample minimisation, confirmation and replay (authztools-5di).

The corpus is every seeded source defect of the Cedar spike that SymCC
refutes (spikes/policy-language/cedar/results/defects.json), plus the I1
seeded defect. Each counterexample must be minimal, in range, confirmed
by the concrete evaluator, and replayable from an evidence bundle.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from authztools.cli import EXIT_REFUSED, EXIT_UNSOUND, main
from authztools.toolchain import Decision, ProofStatus, Toolchain
from authztools.verify import evidence
from authztools.verify.counterexample import (
    LONG_CANDIDATES,
    CounterexampleError,
    Minimised,
    Replay,
    Slice,
    evaluate,
    minimise,
    record,
    violated,
)
from golden_cases import REPO

pytestmark = pytest.mark.toolchain

R = REPO / "tests" / "fixtures" / "reference"
SCHEMA = R / "schema.cedarschema"
E = R / "envelopes"
DESCRIBE_TABLE = ("User", 'Action::"describe"', "Table")
LOOKUP = ("User", 'Action::"crm___lookup_customer"', "Gateway")
REFUND = ("User", 'Action::"crm___issue_refund"', "Gateway")

# (case id, query, env, policy sets after the defective source)
CORPUS: list[tuple[str, str, tuple[str, str, str], Path, tuple[Path, ...]]] = [
    ("I1-no_pii_forbid", "implies", ("User", 'Action::"read"', "Column"), R / "defects/no_pii_forbid.cedar",
     (R / "I1_pii.cedar",)),
    ("X1a-I2", "implies", DESCRIBE_TABLE, R / "defects/X1a/policies.cedar", (E / "I2_table.cedar",)),
    ("X1b-I2", "implies", DESCRIBE_TABLE, R / "defects/X1b/policies.cedar", (E / "I2_table.cedar",)),
    ("X2-R1", "implies", DESCRIBE_TABLE, R / "defects/X2/policies.cedar", (E / "R1_clearance_table.cedar",)),
    ("X3-I3", "implies", LOOKUP, R / "defects/X3/policies.cedar", (E / "I3_residual.cedar",)),
    ("X3-I4", "always-denies", ("User", 'Action::"crm___future_readonly_tool"', "Gateway"),
     R / "defects/X3/policies.cedar", ()),
    ("X3-I7", "implies", REFUND, R / "defects/X3/policies.cedar", (E / "I7_refund.cedar",)),
    ("X4-I7", "implies", REFUND, R / "defects/X4/policies.cedar", (E / "I7_refund.cedar",)),
    ("X6a-I3", "implies", LOOKUP, R / "defects/X6a/policies.cedar", (E / "I3_residual.cedar",)),
    ("X6b-I2", "implies", LOOKUP, R / "defects/X6b/policies.cedar", (E / "I2_agent.cedar",)),
    ("X6b-I3", "implies", LOOKUP, R / "defects/X6b/policies.cedar", (E / "I3_residual.cedar",)),
    ("X7-I7", "implies", REFUND, R / "defects/X7/policies.cedar", (E / "I7_refund.cedar",)),
    ("X8-I7", "implies", REFUND, R / "defects/X8/policies.cedar", (E / "I7_refund.cedar",)),
]  # fmt: skip

_SCHEMA = json.loads((REPO / "docs/design/audit-report.schema.json").read_text())
CX_VALIDATOR = jsonschema.Draft202012Validator({"$ref": "#/$defs/counterexample", "$defs": _SCHEMA["$defs"]})


def _replay(case: tuple[str, str, tuple[str, str, str], Path, tuple[Path, ...]]) -> Replay:
    _, query, env, source, others = case
    return Replay(query, env, SCHEMA, (source, *others))


def _minimised(tc: Toolchain, rp: Replay) -> Minimised:
    r = tc.cedar.symcc(rp.query, rp.env, rp.schema, *rp.policies)
    assert r.status is ProofStatus.REFUTED and r.counterexample is not None
    return minimise(tc, rp, r.counterexample)


@pytest.fixture(scope="module")
def corpus(toolchain: Toolchain) -> dict[str, tuple[Replay, Minimised]]:
    out: dict[str, tuple[Replay, Minimised]] = {}
    for case in CORPUS:
        rp = _replay(case)
        out[case[0]] = (rp, _minimised(toolchain, rp))
    return out


def _longs(v: Any) -> list[int]:
    if isinstance(v, bool):
        return []
    if isinstance(v, int):
        return [v]
    if isinstance(v, dict):
        return [x for y in v.values() for x in _longs(y)]  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
    if isinstance(v, list):
        return [x for y in v for x in _longs(y)]  # pyright: ignore[reportUnknownVariableType]
    return []


CASE_IDS = [c[0] for c in CORPUS]


@pytest.mark.parametrize("cid", CASE_IDS)
def test_record_conforms_to_audit_report_schema(
    cid: str, corpus: dict[str, tuple[Replay, Minimised]]
) -> None:
    _, m = corpus[cid]
    rec = record(f"cx-{cid}", m)
    CX_VALIDATOR.validate(rec)  # pyright: ignore[reportUnknownMemberType]
    assert (rec["kind"], rec["expected"], rec["actual"]) == ("wrongly-allowed", "deny", "allow")
    assert rec["determining_rules"]


@pytest.mark.parametrize("cid", CASE_IDS)
def test_counterexample_is_minimal(
    cid: str, corpus: dict[str, tuple[Replay, Minimised]], toolchain: Toolchain
) -> None:
    rp, m = corpus[cid]
    assert m.dropped_entities > 0  # SymCC lists the whole environment
    for i in range(len(m.slice.entities)):
        smaller = copy.deepcopy(m.slice)
        del smaller.entities[i]
        assert not violated(rp.query, evaluate(toolchain, rp, smaller)), f"entity {i} is not needed"


@pytest.mark.parametrize("cid", CASE_IDS)
def test_values_are_in_range_and_ids_readable(cid: str, corpus: dict[str, tuple[Replay, Minimised]]) -> None:
    _, m = corpus[cid]
    bound = max(abs(c) for c in LONG_CANDIDATES)
    assert all(abs(v) <= bound for v in _longs([e["attrs"] for e in m.slice.entities] + [m.slice.context]))
    assert all(e["uid"]["id"] for e in m.slice.entities)
    assert '::""' not in m.slice.principal + m.slice.resource


@pytest.mark.parametrize("cid", CASE_IDS)
def test_replays_from_evidence_bundle(
    cid: str, corpus: dict[str, tuple[Replay, Minimised]], toolchain: Toolchain, tmp_path: Path
) -> None:
    rp, m = corpus[cid]
    rec = record(f"cx-{cid}", m)
    evidence.write(tmp_path, rec, rp)
    e = evidence.explain(toolchain, tmp_path, rec["id"])
    assert e.reproduced
    assert [r.decision for r in e.results] == m.decisions
    assert e.results[0].decision is Decision.ALLOW


def test_out_of_range_raw_value_is_simplified(toolchain: Toolchain) -> None:
    """X1a: SymCC picked clearance 9223372036854775806 in the spike; the report stays small."""
    rp = _replay(CORPUS[1])
    m = _minimised(toolchain, rp)
    user = next(e for e in m.slice.entities if e["uid"]["type"] == "User")
    assert 0 <= user["attrs"]["clearance"] <= 3


def test_domain_clamps_values(toolchain: Toolchain) -> None:
    rp = _replay(CORPUS[1])
    r = toolchain.cedar.implies(rp.env, rp.schema, *rp.policies)
    assert r.counterexample is not None
    m = minimise(toolchain, rp, r.counterexample, domains={("Table", "classification"): (0, 2)})
    table = next(e for e in m.slice.entities if e["uid"]["type"] == "Table")
    assert 0 <= table["attrs"]["classification"] <= 2


def test_unconfirmed_counterexample_is_refused(toolchain: Toolchain) -> None:
    """A counterexample that the concrete evaluator does not reproduce is never reported."""
    rp = _replay(CORPUS[1])
    r = toolchain.cedar.implies(rp.env, rp.schema, *rp.policies)
    assert r.counterexample is not None
    fixed = Replay(rp.query, rp.env, rp.schema, (R / "policies.cedar", *rp.policies[1:]))  # correct policy
    with pytest.raises(CounterexampleError, match="does not reproduce"):
        minimise(toolchain, fixed, r.counterexample)


def test_cli_explain(
    corpus: dict[str, tuple[Replay, Minimised]], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rp, m = corpus["X7-I7"]
    rec = record("cx-X7-I7", m)
    path = evidence.write(tmp_path, rec, rp)
    assert main(["explain", "--bundle", str(tmp_path), "--counterexample", "cx-X7-I7"]) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[-1] == "reproduced"
    assert "A2.finance" in out  # the determining rule of the defective source

    # Tampered evidence no longer reproduces.
    doc = json.loads(path.read_text())
    user = next(e for e in doc["counterexample"]["entities"] if e["uid"]["type"] == "User")
    user["attrs"]["employment"] = {"__entity": {"type": "Employment", "id": "contractor"}}
    path.write_text(json.dumps(doc))
    assert main(["explain", "--bundle", str(tmp_path), "--counterexample", "cx-X7-I7"]) == EXIT_UNSOUND
    assert "NOT reproduced" in capsys.readouterr().out

    # Missing inputs or ids are errors, not passes.
    assert main(["explain", "--bundle", str(tmp_path), "--counterexample", "cx-nope"]) == EXIT_REFUSED
    for f in (tmp_path / "evidence" / "inputs").iterdir():
        f.unlink()
    assert main(["explain", "--bundle", str(tmp_path), "--counterexample", "cx-X7-I7"]) == EXIT_REFUSED


def test_slice_request_omits_empty_context() -> None:
    s = Slice('User::"u"', 'Action::"a"', 'T::"t"', {}, [])
    assert "context" not in s.request()

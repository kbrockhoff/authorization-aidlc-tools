"""Access diff between two audit report bundles (intent G6; authztools-1bp.4)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from authztools.cli import EXIT_REFUSED, main
from authztools.report.build import effective_access
from authztools.report.diff import DiffError, changed, diff, load_report, render_markdown
from authztools.toolchain import Toolchain
from golden_cases import REPO

R = REPO / "tests" / "fixtures" / "reference"
BASE = REPO / "tests" / "fixtures" / "cosign" / "keyless" / "report.json"  # the reference report from CI


def base() -> dict[str, Any]:
    return json.loads(BASE.read_text())


def _principal(r: dict[str, Any], p: str) -> dict[str, Any]:
    return next(x for x in r["effective_access"]["principals"] if x["principal"] == p)


def test_identical_reports_have_no_diff() -> None:
    d = diff(base(), base())
    assert not changed(d)
    assert d["basis"]["same"]
    assert "No change in access" in render_markdown(d)


def test_gained_lost_and_enforcement_changes() -> None:
    b, h = base(), base()
    pe = _principal(h, 'User::"data_engineer"')
    first = pe["grants"][0]
    lost = (first["resource"], first["actions"].pop(0)["action"])  # one action no longer granted
    pe["grants"].append({
        "resource": 'Table::"hr.new_table"', "resource_type": "Table",
        "actions": [{"action": "read", "by": ["P1.table"]}], "enforced_on": ["aws-lf"],
    })  # fmt: skip
    second = pe["grants"][1]
    second["enforced_on"] = [*second["enforced_on"], "gcp-agent-gateway"]
    d = diff(b, h)
    assert [(g["principal"], g["action"], g["resource"]) for g in d["access"]["gained"]] == [
        ('User::"data_engineer"', "read", 'Table::"hr.new_table"')
    ]
    assert d["access"]["gained"][0]["by"] == ["P1.table"]
    assert [(g["resource"], g["action"]) for g in d["access"]["lost"]] == [lost]
    moved = d["access"]["enforcement_changed"]
    assert {m["resource"] for m in moved} == {second["resource"]}
    assert all("gcp-agent-gateway" in m["head"] and "gcp-agent-gateway" not in m["base"] for m in moved)
    md = render_markdown(d)
    assert "**1 gained**, **1 lost**" in md and "### Gained" in md and "hr.new_table" in md


def test_property_and_target_changes() -> None:
    b, h = base(), base()
    h["properties"][0]["result"] = "violated"
    t = next(x for x in h["targets"] if x["id"] == "gcp-agent-gateway")
    t["untranslatable"] = [u for u in t["untranslatable"] if u["rule"] != "A2.finance"]
    plan = next(i for i in h["inputs"] if i["path"] == "plans/aws-lf/lf-plan.json")
    plan["sha256"] = "0" * 64
    d = diff(b, h)
    assert [(p["id"], p["base"]["result"], p["head"]["result"]) for p in d["properties"]] == [
        (b["properties"][0]["id"], "holds", "violated")
    ]
    by_id = {x["id"]: x for x in d["targets"]}
    assert set(by_id) == {"aws-lf", "gcp-agent-gateway"}
    assert by_id["aws-lf"]["plan"]["changed"] == ["plans/aws-lf/lf-plan.json"]
    assert by_id["gcp-agent-gateway"]["untranslatable"] == {"added": [], "removed": ["A2.finance"]}
    h["targets"] = [x for x in h["targets"] if x["id"] != "aws-agentcore"]
    assert next(x for x in diff(b, h)["targets"] if x["id"] == "aws-agentcore")["status"] == "removed"


def test_markdown_caps_rows_and_flags_a_different_snapshot() -> None:
    b, h = base(), copy.deepcopy(base())
    next(i for i in h["inputs"] if i["role"] == "entity-snapshot")["sha256"] = "e" * 64  # other contents
    for p in h["effective_access"]["principals"]:
        p["grants"] = []
    d = diff(b, h)
    assert not d["basis"]["same"] and len(d["access"]["lost"]) > 5
    md = render_markdown(d, max_rows=5)
    assert "The two snapshots differ" in md
    assert f"and {len(d['access']['lost']) - 5} more" in md


@pytest.mark.parametrize("basis", ["not computed", "not computed (effective_access: false)", None, "", "  "])
def test_refuses_without_effective_access(tmp_path: Path, basis: str | None) -> None:
    r = base()
    r["effective_access"] = {"principals": []} if basis is None else {"basis": basis, "principals": []}
    (tmp_path / "report.json").write_text(json.dumps(r))
    with pytest.raises(DiffError, match="not computed"):
        load_report(tmp_path)
    with pytest.raises(DiffError, match=r"no report\.json"):
        load_report(tmp_path / "missing")
    assert main(["diff", "--base", str(BASE), "--head", str(tmp_path)]) == EXIT_REFUSED


def test_cli_writes_json_and_markdown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    h = base()
    _principal(h, 'User::"data_engineer"')["grants"] = []
    (tmp_path / "head").mkdir()
    (tmp_path / "head" / "report.json").write_text(json.dumps(h))
    j, m = tmp_path / "d.json", tmp_path / "d.md"
    rc = main(["diff", "--base", str(BASE.parent), "--head", str(tmp_path / "head"),
               "--json", str(j), "--markdown", str(m)])  # fmt: skip
    assert rc == 0  # a diff decides nothing
    out = capsys.readouterr().out
    assert out == m.read_text() and "### Lost" in out
    d = json.loads(j.read_text())
    assert d["access"]["lost"] and not d["access"]["gained"]


@pytest.mark.toolchain
def test_removing_the_pii_forbid_gains_exactly_pii_column_reads(toolchain: Toolchain) -> None:
    """Seeded change: P3 (PII columns need pii_access) removed. Every gained grant is a read of
    a PII column by a principal without pii_access, and nothing is lost."""
    schema = toolchain.cedar.translate_schema(R / "schema.cedarschema")

    def nowhere(*_: object) -> list[str]:
        return []

    def report(policies: Path) -> dict[str, Any]:
        ea = effective_access(toolchain, schema, policies, R / "entities.json", nowhere, R)
        return {"report_id": None, "verdict": {}, "effective_access": ea}

    d = diff(report(R / "policies.cedar"), report(R / "defects" / "no_pii_forbid.cedar"))
    attrs = {
        f"{e['uid']['type']}::{json.dumps(e['uid']['id'])}": e.get("attrs", {})
        for e in json.loads((R / "entities.json").read_text())
    }
    gained = d["access"]["gained"]
    assert gained and not d["access"]["lost"]
    for g in gained:
        assert (g["action"], g["resource_type"]) == ("read", "Column")
        assert attrs[g["resource"]].get("pii") is True
        assert not attrs[g["principal"]].get("pii_access")
        assert "P3" not in g["by"]


def test_enforcement_change_of_one_action_is_reported() -> None:
    """authztools-1bp.26 (review): with per-action enforced_on, losing a target for one action of a
    grant row shows up even though the row keeps its other actions enforced."""
    b, h = base(), base()
    for r in (b, h):
        for p in r["effective_access"]["principals"]:
            for g in p["grants"]:
                for a in g["actions"]:
                    a["enforced_on"] = list(g.get("enforced_on", []))
    g = next(g for p in h["effective_access"]["principals"] for g in p["grants"]
             if len(g["actions"]) > 1 and g["enforced_on"])  # fmt: skip
    lost = g["actions"][0]
    lost["enforced_on"] = []
    moved = diff(b, h)["access"]["enforcement_changed"]
    assert [(m["resource"], m["action"], m["head"]) for m in moved] == [(g["resource"], lost["action"], [])]


def test_snapshot_change_is_flagged_by_content_even_with_no_access_change() -> None:
    """Review: same basis text but different entity-snapshot digest is a different snapshot, and the
    Markdown says so even when nothing else changed."""
    b, h = base(), base()
    snap = next(i for i in h["inputs"] if i["role"] == "entity-snapshot")
    snap["sha256"] = "f" * 64
    d = diff(b, h)
    assert d["basis"]["base"] == d["basis"]["head"] and not d["basis"]["same"]
    assert not changed(d)
    md = render_markdown(d)
    assert "No change in access" in md and "The two snapshots differ" in md
    assert diff(b, base())["basis"]["same"]


def test_effective_access_structure_is_validated(tmp_path: Path) -> None:
    """Review round 2: a null basis or a non-list principals is no evidence of access."""
    bad: list[object] = [
        {"basis": None},
        {"basis": 3, "principals": []},
        {"basis": "x", "principals": None},
        "x",
    ]
    for ea in bad:
        r = base()
        r["effective_access"] = ea
        (tmp_path / "report.json").write_text(json.dumps(r))
        with pytest.raises(DiffError):
            load_report(tmp_path)
    r = base()
    r["effective_access"] = {"basis": "computed, nobody has access", "principals": []}  # a real empty result
    (tmp_path / "report.json").write_text(json.dumps(r))
    assert load_report(tmp_path)["effective_access"]["principals"] == []


def test_snapshot_sameness_uses_digests_not_paths() -> None:
    """Review round 2: the base report of a worktree names another path; same digest, same snapshot."""
    b, h = base(), base()
    b["effective_access"]["basis"] = b["effective_access"]["basis"].replace(
        "tests/", ".authz-work/base/tests/"
    )
    d = diff(b, h)
    assert d["basis"]["base"] != d["basis"]["head"] and d["basis"]["same"]
    assert "snapshots differ" not in render_markdown(d)

"""Cedar source lint over the IR (authztools-b3w)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from authztools.cli import EXIT_UNSOUND, main
from authztools.lint.cedar import LintConfig, Located, lint
from authztools.lint.cedar.locate import policy_spans
from authztools.lint.cedar.rules import Finding, SchemaView, lint_entities, lint_policies
from authztools.toolchain import Toolchain
from golden_cases import REPO

REF = REPO / "tests" / "fixtures" / "reference"
CFG = LintConfig(ranks={"classification": (0, 2), "clearance": (0, 2)}, tool_group="crm")

SCHEMA = SchemaView.from_json(
    {
        "": {
            "entityTypes": {
                "User": {"shape": {"type": "Record", "attributes": {"clearance": {"type": "Long"}}}},
                "Table": {
                    "shape": {
                        "type": "Record",
                        "attributes": {"classification": {"type": "Long"}},
                    }
                },
                "View": {
                    "shape": {
                        "type": "Record",
                        "attributes": {"classification": {"type": "Long", "required": False}},
                    }
                },
                "Gateway": {},
            },
            "actions": {
                "read": {"appliesTo": {"resourceTypes": ["Table"]}},
                "data": {},
                "export": {"memberOf": [{"id": "data"}], "appliesTo": {"resourceTypes": ["Table"]}},
                "crm": {},
                "Destructive": {},
                "crm___lookup": {"memberOf": [{"id": "crm"}], "appliesTo": {"resourceTypes": ["Gateway"]}},
                "crm___delete": {
                    "memberOf": [{"id": "crm"}, {"id": "Destructive"}],
                    "appliesTo": {"resourceTypes": ["Gateway"]},
                },
            },
        }
    }
)

ALL = {"op": "All"}


def act(op: str, *ids: str) -> dict[str, Any]:
    ents = [{"type": "Action", "id": i} for i in ids]
    return {"op": op, "entity": ents[0]} if op == "==" or len(ents) == 1 else {"op": op, "entities": ents}


def pol(
    effect: str = "permit",
    action: dict[str, Any] | None = None,
    resource: dict[str, Any] | None = None,
    when: dict[str, Any] | None = None,
    unless: dict[str, Any] | None = None,
    pid: str | None = "p",
) -> dict[str, Any]:
    conds = [{"kind": "when", "body": when}] if when else []
    conds += [{"kind": "unless", "body": unless}] if unless else []
    return {
        "effect": effect,
        "principal": ALL,
        "action": action or act("==", "read"),
        "resource": resource or ALL,
        "conditions": conds,
        "annotations": {"id": pid} if pid else {},
    }


def run(*ps: dict[str, Any], cfg: LintConfig = CFG, templates: dict[str, Any] | None = None) -> list[Finding]:
    est = {"staticPolicies": {(p["annotations"].get("id") or f"policy{n}"): p for n, p in enumerate(ps)}}
    if templates:
        est["templates"] = templates
    return lint_policies(est, SCHEMA, cfg)


def codes(fs: list[Finding]) -> list[tuple[str, str]]:
    return [(f.code, f.severity) for f in fs]


def attr(var: str, name: str) -> dict[str, Any]:
    return {".": {"left": {"Var": var}, "attr": name}}


def cmp(op: str, left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    return {op: {"left": left, "right": right}}


LIKE_ADMIN = {
    "like": {"left": attr("principal", "role"), "pattern": ["Wildcard", {"Literal": "admin"}, "Wildcard"]}
}


# --------------------------------------------------------------------------- locate (offline)


def test_spans_follow_cedar_policy_keys() -> None:
    text = (
        "// header; with a semicolon\n"
        '@id("a")\n'
        'permit (principal, action, resource) when { "x;y" == "x;y" };\n'
        "\n"
        "forbid (principal, action, resource);\n"
        '@advice("no id") @id("b\\"q") permit (principal, action, resource)\n'
        "when { true };\n"
    )
    assert [(s.key, s.start_line, s.end_line) for s in policy_spans(text)] == [
        ("a", 2, 3),
        ("policy1", 5, 5),
        ('b"q', 6, 7),
    ]


# --------------------------------------------------------------------------- rules (offline)


def test_missing_id() -> None:
    fs = run(pol(pid=None))
    assert codes(fs) == [("L1", "error")] and fs[0].key == "policy0"


def test_rank_literals_out_of_range_either_side_and_negative() -> None:
    fs = run(
        pol(when=cmp("<=", attr("resource", "classification"), {"Value": 3})),
        pol(pid="q", when=cmp(">", {"Value": -1}, attr("principal", "clearance"))),
        pol(pid="r", when=cmp("==", attr("resource", "classification"), {"neg": {"arg": {"Value": 1}}})),
        pol(pid="ok", when=cmp("<=", attr("resource", "classification"), {"Value": 2})),
        pol(pid="other", when=cmp("==", attr("resource", "size"), {"Value": 99})),
    )
    assert [(f.code, f.subject) for f in fs] == [("L2", "p"), ("L2", "q"), ("L2", "r")]
    assert "rank literal -1 on .clearance outside 0..2" in fs[1].message


def test_open_set_group_of_tools_is_an_error_with_hole_class() -> None:
    for scope in (act("in", "crm"), act("in", "Destructive"), act("in", "read", "crm")):
        fs = run(pol(action=scope))
        assert codes(fs) == [("L3", "error")] and fs[0].hole_class == "8b.2", scope


def test_open_set_unconstrained_action() -> None:
    assert codes(run(pol(action=ALL))) == [("L3", "error")]  # can reach Gateway tools
    gateway = {"op": "is", "entity_type": "Gateway"}
    assert codes(run(pol(action=ALL, resource=gateway))) == [("L3", "error")]
    table = {"op": "is", "entity_type": "Table"}
    assert codes(run(pol(action=ALL, resource=table))) == [("L3", "warning")]
    assert codes(run(pol(action=ALL), cfg=LintConfig())) == [("L3", "warning")]


def test_open_set_non_tool_group_warns_and_leaves_are_fine() -> None:
    fs = run(pol(action=act("in", "data")))
    assert codes(fs) == [("L3", "warning")] and fs[0].hole_class is None
    assert run(pol(action=act("in", "read", "export")), pol(pid="q", action=act("==", "crm___lookup"))) == []


def test_open_set_ignores_forbids() -> None:
    assert run(pol("forbid", action=ALL), pol("forbid", pid="q", action=act("in", "crm"))) == []


def test_unknown_tool_group() -> None:
    fs = run(pol(), cfg=LintConfig(tool_group="nope"))
    assert codes(fs) == [("L3", "error")] and fs[0].file == "schema"


def test_fragment_templates_and_empty_set() -> None:
    fs = run(
        pol(when=cmp("==", {"Set": []}, attr("principal", "tags"))),
        templates={"policy1": pol(pid=None)},
    )
    assert [(f.code, f.key) for f in fs] == [("L6", "policy1"), ("L6", "p")]


def test_like_over_principal_only_where_it_widens_access() -> None:
    fs = run(pol(when=LIKE_ADMIN))
    assert codes(fs) == [("L7", "warning")] and fs[0].hole_class == "8b.4"
    assert run(pol(unless=LIKE_ADMIN)) == []  # narrows a permit
    assert codes(run(pol("forbid", unless=LIKE_ADMIN))) == [("L7", "warning")]  # narrows a forbid
    assert run(pol("forbid", when=LIKE_ADMIN)) == []
    exact = {"like": {"left": attr("principal", "role"), "pattern": [{"Literal": "a"}]}}
    on_resource = {"like": {"left": attr("resource", "name"), "pattern": ["Wildcard"]}}
    assert run(pol(when=exact), pol(pid="q", when=on_resource)) == []


def test_entity_ranks() -> None:
    ents: list[dict[str, Any]] = [
        {"uid": {"type": "Table", "id": "ok"}, "attrs": {"classification": 2}},
        {"uid": {"type": "Table", "id": "untagged"}, "attrs": {}},
        {"uid": {"type": "Table", "id": "big"}, "attrs": {"classification": 3}},
        {"uid": {"type": "User", "id": "bool"}, "attrs": {"clearance": True}},
        {"uid": {"type": "View", "id": "optional"}, "attrs": {}},
        {"uid": {"type": "Gateway", "id": "g"}, "attrs": {}},
    ]
    fs = lint_entities(ents, SCHEMA, CFG)
    assert [(f.subject, f.hole_class) for f in fs] == [
        ('Table::"untagged"', "8a.5"),
        ('Table::"big"', None),
        ('User::"bool"', None),
    ]
    assert all(f.code == "L4" and f.file == "entities" for f in fs)


# --------------------------------------------------------------------------- real toolchain


def _lint(tc: Toolchain, policies: Path, entities: Path | None = REF / "entities.json") -> list[Located]:
    return lint(tc, REF / "schema.cedarschema", policies, entities, CFG)


@pytest.mark.toolchain
def test_reference_policy_is_lint_clean(toolchain: Toolchain) -> None:
    assert _lint(toolchain, REF / "policies.cedar") == []


@pytest.mark.toolchain
def test_reference_with_json_schema(toolchain: Toolchain) -> None:
    assert lint(toolchain, REF / "schema.json", REF / "policies.cedar", REF / "entities.json", CFG) == []


# Spike results (spikes/policy-language/cedar/results/defects.json): only X3
# and X5 are lint findings; the others are caught by proofs and tests.
@pytest.mark.toolchain
@pytest.mark.parametrize("defect", ["X1a", "X1b", "X2", "X4", "X6a", "X6b", "X7", "X8"])
def test_seeded_defects_caught_elsewhere_are_lint_clean(toolchain: Toolchain, defect: str) -> None:
    assert _lint(toolchain, REF / "defects" / defect / "policies.cedar") == []


@pytest.mark.toolchain
def test_x3_any_crm_tool(toolchain: Toolchain) -> None:
    (loc,) = _lint(toolchain, REF / "defects" / "X3" / "policies.cedar")
    assert (loc.finding.code, loc.finding.subject, loc.finding.hole_class) == ("L3", "X3", "8b.2")
    assert "action group crm" in loc.finding.message
    lines: list[str] = (REF / "defects" / "X3" / "policies.cedar").read_text().splitlines()
    assert loc.line is not None and loc.end_line is not None
    assert lines[loc.line - 1] == '@id("X3")' and lines[loc.end_line - 1].endswith("};")


@pytest.mark.toolchain
def test_x5_untagged_table(toolchain: Toolchain) -> None:
    (loc,) = _lint(toolchain, REF / "policies.cedar", REF / "defects" / "X5" / "entities.json")
    assert (loc.finding.code, loc.finding.subject) == ("L4", 'Table::"hr.compensation_bands"')
    assert loc.path.name == "entities.json" and loc.line is not None


@pytest.mark.toolchain
def test_strict_validation_failure_is_l0(toolchain: Toolchain) -> None:
    fs = lint(toolchain, REF / "schema.cedarschema", REPO / "tests/fixtures/symcc/ill_typed.cedar")
    assert ("L0", "error") in codes([f.finding for f in fs])


@pytest.mark.toolchain
def test_parse_failure_is_l0(toolchain: Toolchain) -> None:
    fs = lint(toolchain, REF / "schema.cedarschema", REPO / "tests/fixtures/symcc/syntax_error.cedar")
    assert {f.finding.code for f in fs} == {"L0"}


@pytest.mark.toolchain
def test_cli(toolchain: Toolchain, capsys: pytest.CaptureFixture[str]) -> None:
    del toolchain
    base = ["lint", "cedar", "--schema", str(REF / "schema.cedarschema"), "--tool-group", "crm"]
    rank = ["--rank", "classification=0..2", "--rank", "clearance=0..2"]
    assert main([*base, *rank, "--policies", str(REF / "policies.cedar")]) == 0
    x3 = REF / "defects" / "X3" / "policies.cedar"
    assert main([*base, *rank, "--policies", str(x3)]) == EXIT_UNSOUND
    assert "error L3 [X3]" in capsys.readouterr().out


@pytest.mark.parametrize(
    "shape",
    [{"type": "R"}, {"type": "EntityOrCommon", "name": "R"}, {"type": "EntityOrCommon", "name": "NS::R"}],
)
def test_entity_shapes_from_common_types(shape: dict[str, Any]) -> None:
    """Review fix (PR #5): rank attributes behind a common type are still linted."""
    view = SchemaView.from_json(
        {
            "NS": {
                "commonTypes": {"R": {"type": "Record", "attributes": {"classification": {"type": "Long"}}}},
                "entityTypes": {"Table": {"shape": shape}},
                "actions": {},
            }
        }
    )
    assert view.attributes["NS::Table"] == {"classification": True}
    ents: list[dict[str, Any]] = [{"uid": {"type": "NS::Table", "id": "t"}, "attrs": {"classification": 3}}]
    assert [f.code for f in lint_entities(ents, view, CFG)] == ["L4"]

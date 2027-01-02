"""Audit report generator (authztools-2gy; docs/design/audit-report.md)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import jsonschema
import pytest
import yaml

from authztools.cli import EXIT_REFUSED, EXIT_UNSOUND, main
from authztools.report.build import compliance_status, load_mapping, load_schema
from authztools.report.jcs import canonical, digest
from authztools.report.run import ReportError, generate, load_config
from authztools.toolchain import Toolchain
from golden_cases import REPO

R = REPO / "tests" / "fixtures" / "reference"
EXAMPLE = json.loads((REPO / "docs" / "design" / "examples" / "reference-audit-report.json").read_text())
MAPPINGS = REPO / "docs" / "design" / "examples" / "compliance"


def _config(tmp: Path, extra: str = "", policies: str = "policies.cedar") -> Path:
    text = (R / "authztools.yaml").read_text().replace("policies: policies.cedar", f"policies: {policies}")
    cfg = R / f".tmp-{tmp.name}.yaml"
    cfg.write_text(text + extra)
    return cfg


@pytest.fixture(scope="module")
def bundle(toolchain: Toolchain, tmp_path_factory: pytest.TempPathFactory) -> tuple[dict[str, Any], Path]:
    out = tmp_path_factory.mktemp("bundle")
    cfg = _config(out)
    try:
        return generate(toolchain, load_config(cfg), out), out
    finally:
        cfg.unlink()


# --------------------------------------------------------------------------- JCS (offline)


def test_jcs_canonical_form() -> None:
    assert canonical({"b": 1, "a": [True, None, "é"], "c": 1.5}) == '{"a":[true,null,"é"],"b":1,"c":1.5}'
    assert canonical(1e21) == "1e+21" and canonical(2.0) == "2" and canonical(0.000001) == "0.000001"
    assert digest({"a": 1}) == digest({"a": 1})


# --------------------------------------------------------------------------- reference report


@pytest.mark.toolchain
def test_reference_report_is_schema_valid_and_has_the_example_structure(
    bundle: tuple[dict[str, Any], Path],
) -> None:
    r, out = bundle
    on_disk = json.loads((out / "report.json").read_text())
    jsonschema.Draft202012Validator(load_schema()).validate(on_disk)  # pyright: ignore[reportUnknownMemberType]
    assert set(EXAMPLE) - {"proof_artifacts", "waivers"} <= set(r)
    assert {p["id"] for p in r["properties"]} == {
        "H1",
        "I1",
        "I2",
        "I3",
        "I4",
        "I5",
        "I7",
        "R1",
        "I6.aws-agentcore",
        "I6.aws-lf",
        "I6.gcp-agent-gateway",
        "TP.TP-RATE",
        "TP.TP-BUDGET",
        "TP.TP-PREREQ",
    }
    # The same verdict as the design example: Google soundness is exhaustive, proof is required.
    assert r["verdict"] == EXAMPLE["verdict"]
    for name in (
        "report.md",
        "report.html",
        "findings.sarif",
        "plans/aws-agentcore/policies/A2.sales.cedar",
        "plans/gcp-agent-gateway/uap-plan.json",
    ):
        assert (out / name).is_file(), name
    assert all(not i["path"].startswith("/") for i in r["inputs"])
    assert len(list((out / "evidence" / "inputs").iterdir())) == len(r["inputs"])


@pytest.mark.toolchain
def test_traceability_covers_every_rule_and_target(bundle: tuple[dict[str, Any], Path]) -> None:
    r, _ = bundle
    rules = {s["id"] for s in r["traceability"]["source_rules"]}
    pairs = {(x["rule"], x["target"]) for x in r["traceability"]["links"]}
    assert pairs == {(rule, t["id"]) for rule in rules for t in r["targets"]}
    links = {(x["rule"], x["target"]): x["relation"] for x in r["traceability"]["links"]}
    assert links[("A2.sales", "aws-agentcore")] == "narrowed"  # rounding-safe lessThan
    assert links[("A2.sales", "gcp-agent-gateway")] == "untranslatable"
    assert links[("P1.table", "aws-agentcore")] == "not-applicable"
    a1 = next(s for s in r["traceability"]["source_rules"] if s["id"] == "A1")
    assert a1["plane"] == "agent" and a1["location"]["start_line"] < a1["location"]["end_line"]


@pytest.mark.toolchain
def test_effective_access(bundle: tuple[dict[str, Any], Path]) -> None:
    r, _ = bundle
    grants = {
        p["principal"]: {g["resource"]: g for g in p["grants"]} for p in r["effective_access"]["principals"]
    }
    us = grants['User::"sales_analyst_us"']
    assert {a["action"] for a in us['Table::"sales.orders"']["actions"]} >= {"read", "describe"}
    lookup = us['Gateway::"crm"']
    assert [a["action"] for a in lookup["actions"]] == ["crm___lookup_customer"]
    assert lookup["enforced_on"] == ["aws-agentcore", "gcp-agent-gateway"]
    assert 'Gateway::"crm"' not in grants['User::"sales_contractor"']  # P6.agent


@pytest.mark.toolchain
def test_findings_and_sarif(bundle: tuple[dict[str, Any], Path]) -> None:
    r, out = bundle
    rules = sorted({f["rule_id"] for f in r["findings"]})
    assert rules == ["agentcore/bound-narrowed", "hygiene/redundant"]
    sarif = json.loads((out / "findings.sarif").read_text())
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == len(r["findings"])
    assert sarif["runs"][0]["automationDetails"]["id"] == f"audit/{r['report_id']}"
    assert all(
        x.get("properties", {}).get("hole_class") == "8b.11"
        for x in sarif["runs"][0]["results"]
        if x["ruleId"] == "agentcore/bound-narrowed"
    )


@pytest.mark.toolchain
def test_markdown_and_html(bundle: tuple[dict[str, Any], Path]) -> None:
    _, out = bundle
    md, page = (out / "report.md").read_text(), (out / "report.html").read_text()
    for heading in (
        "Properties",
        "Targets",
        "Assumptions and trust base",
        "Traceability",
        "Effective access",
        "Findings",
        "Compliance",
        "What was verified",
    ):
        assert f"## {heading}" in md and f"<h2>{heading}</h2>" in page
    assert "**Verdict: FAIL**" in md and 'class="fail"' in page
    assert page.startswith("<!doctype html>") and "&lt;" not in page.split("<body>")[0]


@pytest.mark.toolchain
@pytest.mark.parametrize(
    ("mapping", "expected"),
    [
        ("soc2.yaml", {"CC6.1": "failing", "CC6.3": "met"}),
        ("iso27001-2022.yaml", {"A.5.15": "failing", "A.5.18": "met", "A.8.3": "met"}),
        ("nist-800-53.yaml", {"AC-3": "failing", "AC-6": "met", "AC-6(10)": "met"}),
    ],
)
def test_compliance_status_for_the_example_mappings(
    bundle: tuple[dict[str, Any], Path], mapping: str, expected: dict[str, str]
) -> None:
    """`failing` where a control relies on Google soundness (exhaustive < required proof)."""
    r, _ = bundle
    c = compliance_status({"path": mapping, "mapping": load_mapping(MAPPINGS / mapping)}, r)
    assert {x["control"]: x["evidence_status"] for x in c["controls"]} == expected


@pytest.mark.toolchain
def test_compliance_incomplete_when_evidence_did_not_run(bundle: tuple[dict[str, Any], Path]) -> None:
    """With every requirement met but the LF target not run, CC6.1 lacks I6.aws-lf."""
    r, _ = bundle
    patched = json.loads(json.dumps(r))
    patched["properties"] = [p for p in patched["properties"] if p["id"] != "I6.aws-lf"]
    for p in patched["properties"]:
        p["meets_requirement"] = True
    c = compliance_status({"path": "soc2.yaml", "mapping": load_mapping(MAPPINGS / "soc2.yaml")}, patched)
    assert {x["control"]: x["evidence_status"] for x in c["controls"]}["CC6.1"] == "incomplete"


@pytest.mark.toolchain
def test_deterministic_apart_from_run_fields(toolchain: Toolchain, tmp_path: Path) -> None:
    cfg = _config(tmp_path, "effective_access: false\n")
    try:
        a, b = (generate(toolchain, load_config(cfg), tmp_path / n) for n in ("a", "b"))
    finally:
        cfg.unlink()

    def strip(r: dict[str, Any]) -> dict[str, Any]:
        r = json.loads(json.dumps(r))
        r.pop("run")
        for p in r["properties"]:
            for e in p["evidence"]:
                e.pop("solver_seconds", None)
        return r

    assert a["report_id"] == b["report_id"]
    assert strip(a) == strip(b)


@pytest.mark.toolchain
def test_lakeformation_target(bundle: tuple[dict[str, Any], Path]) -> None:
    r, out = bundle
    i6 = next(p for p in r["properties"] if p["id"] == "I6.aws-lf")
    assert (i6["result"], i6["assurance"]["level"], i6["meets_requirement"]) == ("holds", "proof", True)
    assert len(i6["evidence"][0]["environments"]) == 6
    t = next(t for t in r["targets"] if t["id"] == "aws-lf")
    assert t["kind"] == "lakeformation" and t["completeness"] == {"requests_checked": 518, "gaps": []}
    assert all((out / p).is_file() for p in t["plan"])
    links = {x["rule"]: x for x in r["traceability"]["links"] if x["target"] == "aws-lf"}
    assert links["P1.table"]["relation"] == "exact" and any(
        "#grant-" in e for e in links["P1.table"]["elements"]
    )
    assert any("#dcf-orders__sales_analyst_us" in e for e in links["P1.table"]["elements"])
    assert (links["P3"]["relation"], links["A1"]["relation"]) == ("narrowed", "not-applicable")
    status = {a["id"]: a["validation"]["status"] for a in r["assumptions"]}
    assert status["T-LF-ACCOUNT.aws-lf"] == "unvalidated"
    grants = {p["principal"]: p["grants"] for p in r["effective_access"]["principals"]}
    orders = next(g for g in grants['User::"sales_analyst_us"'] if g["resource"] == 'Table::"sales.orders"')
    assert "aws-lf" in orders["enforced_on"]


@pytest.mark.toolchain
def test_lakeformation_account_state_fails_the_verdict(toolchain: Toolchain, tmp_path: Path) -> None:
    text = (
        (R / "authztools.yaml")
        .read_text()
        .replace(
            "{kind: lakeformation, config: lakeformation.yaml}",
            "{kind: lakeformation, config: lakeformation.yaml, account_state: defects/Y1/account.yaml}",
        )
    )
    cfg = R / f".tmp-{tmp_path.name}.yaml"
    cfg.write_text(text + "effective_access: false\n")
    try:
        r = generate(toolchain, load_config(cfg), tmp_path / "out")
    finally:
        cfg.unlink()
    i6 = next(p for p in r["properties"] if p["id"] == "I6.aws-lf")
    assert i6["result"] == "violated" and i6["counterexamples"]
    cx = i6["counterexamples"][0]["id"]
    assert main(["explain", "--bundle", str(tmp_path / "out"), "--counterexample", cx]) == 0
    (f,) = [f for f in r["findings"] if f["rule_id"] == "lakeformation/iam-allowed-principals"]
    assert f["hole_class"] == "8a.1" and f["location"]["path"].endswith("defects/Y1/account.yaml")
    assert f["location"]["start_line"] == 3
    reasons = r["verdict"]["reasons"]
    assert {"code": "property-violated", "ref": "I6.aws-lf"} in reasons
    assert {"code": "error-finding", "ref": f["id"]} in reasons


def test_account_state_only_on_lakeformation_targets(tmp_path: Path) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text(
        "schema: s\npolicies: p\nentities: e\ninvariants: i\n"
        "targets:\n  g: {kind: google, config: g.yaml, account_state: a.yaml}\n"
    )
    with pytest.raises(ReportError, match="account_state applies to lakeformation"):
        load_config(cfg)


@pytest.mark.toolchain
def test_lint_backs_the_encoding_assumptions(bundle: tuple[dict[str, Any], Path]) -> None:
    r, _ = bundle
    status = {a["id"]: a["validation"]["status"] for a in r["assumptions"]}
    assert status["T-RANK"] == status["T-OPENSET"] == "validated"
    assert "'crm'" in next(a["statement"] for a in r["assumptions"] if a["id"] == "T-OPENSET")


@pytest.mark.toolchain
def test_lint_finding_is_located_and_fails_the_verdict(toolchain: Toolchain, tmp_path: Path) -> None:
    cfg = _config(tmp_path, "effective_access: false\n", policies="defects/X3/policies.cedar")
    try:
        r = generate(toolchain, load_config(cfg), tmp_path / "out")
    finally:
        cfg.unlink()
    (l3,) = [f for f in r["findings"] if f["rule_id"] == "L3"]
    assert l3["level"] == "error" and l3["hole_class"] == "8b.2" and l3["message"].startswith("X3: ")
    assert l3["location"]["path"].endswith("defects/X3/policies.cedar")
    assert l3["location"]["start_line"] == 160
    assert {"code": "error-finding", "ref": l3["id"]} in r["verdict"]["reasons"]
    openset = next(a for a in r["assumptions"] if a["id"] == "T-OPENSET")
    assert openset["validation"]["status"] == "unvalidated"
    sarif = json.loads((tmp_path / "out" / "findings.sarif").read_text())
    (res,) = [x for x in sarif["runs"][0]["results"] if x["ruleId"] == "L3"]
    assert res["locations"][0]["physicalLocation"]["region"] == {"startLine": 160, "endLine": 162}


@pytest.mark.toolchain
def test_violated_property_carries_a_replayable_counterexample(toolchain: Toolchain, tmp_path: Path) -> None:
    cfg = _config(tmp_path, "effective_access: false\n", policies="defects/X7/policies.cedar")
    try:
        r = generate(toolchain, load_config(cfg), tmp_path / "out")
    finally:
        cfg.unlink()
    i7 = next(p for p in r["properties"] if p["id"] == "I7")
    assert i7["result"] == "violated" and i7["counterexamples"]
    assert {"code": "property-violated", "ref": "I7"} in r["verdict"]["reasons"]
    cx = i7["counterexamples"][0]["id"]
    assert any(a["kind"] == "counterexample" and a["id"] == cx for a in r["proof_artifacts"])
    assert main(["explain", "--bundle", str(tmp_path / "out"), "--counterexample", cx]) == 0


@pytest.mark.toolchain
def test_cli(
    cosign_toolchain: Toolchain,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    del cosign_toolchain
    for v in ("SIGSTORE_ID_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL"):
        monkeypatch.delenv(v, raising=False)
    cfg = _config(tmp_path, "effective_access: false\n")
    try:
        assert main(["report", "--config", str(cfg), "--out", str(tmp_path / "out")]) == EXIT_UNSOUND
        assert "verdict FAIL" in capsys.readouterr().out
        # release without a key needs a CI OIDC identity for keyless signing: refused locally
        assert main(
            ["report", "--config", str(cfg), "--out", str(tmp_path / "rel"), "--profile", "release"]
        ) == (EXIT_REFUSED)
        assert "keyless signing needs a CI OIDC identity" in capsys.readouterr().err
    finally:
        cfg.unlink()


def test_enforced_on_keeps_each_plan_with_its_target() -> None:
    """PR #18 review: two lakehouse targets each answer for their own plan."""
    from types import SimpleNamespace  # noqa: PLC0415

    from authztools.report.run import _enforced_on, _Plans  # pyright: ignore[reportPrivateUsage]  # noqa: PLC0415

    sales = SimpleNamespace(allowed={("alice", "read", "Table", "sales.orders")})
    finance = SimpleNamespace(allowed={("alice", "read", "Table", "finance.ledger")})
    on = _enforced_on(_Plans(lh=[("sales", cast("Any", sales)), ("finance", cast("Any", finance))]))
    assert on('User::"alice"', 'Table::"finance.ledger"', "Table", ["read"]) == ["finance"]
    assert on('User::"alice"', 'Table::"sales.orders"', "Table", ["read"]) == ["sales"]


def test_session_tag_lint_covers_every_target(tmp_path: Path) -> None:
    """PR #18 review: a first Lake Formation target without role_type does not hide a later
    session-tag target from lint."""
    lf = REPO / "tests" / "fixtures" / "reference" / "lakeformation.yaml"
    roles = REPO / "tests" / "fixtures" / "lf-roles" / "lakeformation.yaml"
    rows = REPO / "tests" / "fixtures" / "lf-roles-rows" / "lakeformation.yaml"
    cfg = tmp_path / "authztools.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "schema": "s",
                "policies": "p",
                "entities": "e",
                "invariants": "i",
                "targets": {
                    "plain": {"kind": "lakeformation", "config": str(lf)},
                    "roles": {"kind": "lakeformation", "config": str(roles)},
                    "rows": {"kind": "lakeformation", "config": str(rows)},
                },
            }
        )
    )
    c = load_config(cfg)
    assert c.lint.session is not None and set(c.lint.session.sources) >= {"department", "clearance"}
    assert [set(s.sources) for s in c.lint_sessions] == [{"regions"}]

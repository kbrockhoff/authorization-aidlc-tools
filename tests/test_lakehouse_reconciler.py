"""The lakehouse reconciler's grant algorithm, proved against the model; desired.json
checked and attested (authztools-ngl.10, integration analysis D10)."""

from __future__ import annotations

import importlib.util
import itertools
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from authztools.cli import EXIT_UNSOUND, main
from authztools.report.attest import subjects
from authztools.report.run import generate
from authztools.report.run import load_config as load_report_config
from authztools.toolchain import ProofStatus, Toolchain
from authztools.translate.lakehouse import reconciler as rc
from authztools.translate.lakehouse import translator as lht
from authztools.translate.lakehouse.reconciler import (
    RECONCILER_FORMAT,
    Table,
    check_desired,
    condition,
    desired_from_plan,
    desired_grants,
)
from authztools.translate.lakehouse.translator import LakehousePlan, translate
from golden_cases import REPO

F = REPO / "tests" / "fixtures" / "lakehouse"
RELEASED = REPO / "tests" / "fixtures" / "lakehouse-reconciler" / "reconciler_v0_6_0.py"
ARN = "arn:aws:iam::111122223333:role/"
MAPPING: dict[str, Any] = {
    "session_tag_key": "Level",
    "label": "sensitivity",
    "values": {"Senior": ["public", "internal", "confidential"], "Junior": ["public"]},
    "domains": ["sales"],
    "regulations": [],
    "eligible_principals": [f"{ARN}analyst"],
    "method": "native_grant",
    "require_session_tags": {"Department": ["Sales"]},
}


def test_condition_carries_the_tags_and_the_marker() -> None:
    c = condition("sales", [("Level", ["Senior"]), ("Department", ["Sales", "Marketing", "Sales"])])
    elig = "lakehouse:abac-eligible:sales"
    assert c == (
        f'context.iam.principalTags.hasTag("{elig}") && ["true"].contains('
        f'context.iam.principalTags.getTag("{elig}"))'
        ' && context.iam.principalTags.hasTag("Level") && ["Senior"].contains('
        'context.iam.principalTags.getTag("Level"))'
        ' && context.iam.principalTags.hasTag("Department") && ["Marketing", "Sales"].contains('
        'context.iam.principalTags.getTag("Department"))'
        ' && "lakehouse-abac:sales" == "lakehouse-abac:sales"'
    )
    released = _released()
    # the released reconciler sorts required tags by key: Department before Level there, so pass
    # the mapped tag first as it does
    assert condition("sales", [("Level", ["Senior"]), ("Department", ["Sales", "Marketing"])]) == (
        released.cedar_condition("sales", elig, "Level", ["Senior"], {"Department": ["Sales", "Marketing"]})
    )


def test_desired_grants_follow_the_algorithm() -> None:
    desired = {
        "tenant": "sales",
        "mappings": {"m": MAPPING, "roles": {**MAPPING, "method": "attribute_role"}},  # no reconciler grants
    }
    orders = Table(
        "orders",
        {"domain": "sales", "sensitivity": "internal"},
        {"id": {"regulation:pii": "false"}, "email": {"regulation:pii": "true"}},
    )
    ledger = Table(
        "ledger", {"domain": "finance", "sensitivity": "public"}, {"id": {"regulation:pii": "false"}}
    )
    gs = desired_grants(desired, [orders, ledger])
    assert {g.table for g in gs} == {None, "orders"}  # finance is outside the mapping's domains
    database = [g for g in gs if g.table is None]  # DESCRIBE on the database, every tag value
    select = [g for g in gs if g.table is not None]
    assert [(g.permissions, g.session) for g in database] == [
        (("DESCRIBE",), (("Level", ("Junior", "Senior")), ("Department", ("Sales",))))
    ]
    # no DESCRIBE on tables; internal data: Senior only; the pii column only if the mapping lists pii
    assert [(g.permissions, g.columns, g.session[0]) for g in select] == [
        (("SELECT",), ("id",), ("Level", ("Senior",)))
    ]
    assert all(g.condition.endswith('"lakehouse-abac:sales" == "lakehouse-abac:sales"') for g in gs)
    pii = desired_grants(
        {"tenant": "sales", "mappings": {"m": {**MAPPING, "regulations": ["pii"]}}}, [orders]
    )
    assert [g.columns for g in pii if g.table is not None] == [("email", "id")]


def _released() -> Any:
    """The released reconciler module (vendored, terraform-aws-lakehouse v0.6.0)."""
    spec = importlib.util.spec_from_file_location("reconciler_v0_6_0", RELEASED)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_reference_equals_the_released_reconciler() -> None:
    """authztools-1tm: our desired_grants is the released reconciler's, grant for grant, on
    every combination of labels, zones and tenant membership, for mappings of every shape."""
    released = _released()
    regs = {"pii": "lh:pii", "gdpr": "lh:gdpr"}
    state = {
        "tenant": "sales", "account_id": "111122223333", "eligibility_tag": "lakehouse:abac-eligible:sales",
        "tenant_tag": {"key": "lh:tenant:sales", "value": "member"}, "zone_key": "lh:zone",
        "zones": {z: {"catalog_id": f"cat-{z}", "database": "sales"} for z in ("raw", "curated")},
        "lf_keys": {"sensitivity": "lh:sens", "domain": "lh:domain", "regulations": regs},
    }  # fmt: skip
    base: dict[str, Any] = {
        "eligible_principals": ["arn:aws:iam::111122223333:role/a"],
        "require_session_tags": {},
    }
    mappings = {
        "by_domain": {**base, "session_tag_key": "Domains", "label": "domain", "zones": ["raw", "curated"],
                      "values": {"Sales": ["sales"], "All": ["sales", "finance"]},
                      "sensitivity_values": ["public", "internal"], "regulations": [], "domains": None},
        "by_sensitivity": {**base, "session_tag_key": "Clearance", "label": "sensitivity",
                           "zones": ["curated"],
                           "values": {"internal": ["public", "internal"], "confidential": ["confidential"]},
                           "sensitivity_values": None, "regulations": ["pii"], "domains": ["sales"],
                           "require_session_tags": {"Employment": ["Employee", "Staff", "Employee"]}},
        "by_regulation": {**base, "session_tag_key": "Training", "label": "regulation", "zones": ["raw"],
                          "values": {"GDPR": ["gdpr"]}, "sensitivity_values": ["public"], "regulations": [],
                          "domains": None},
    }  # fmt: skip
    yn = {"true": "yes", "false": "no"}
    ours_tables: list[Table] = []
    theirs_tables: list[dict[str, Any]] = []
    for n, (dom, sens, zone, member, pii, gdpr) in enumerate(
        itertools.product(
            ("sales", "finance"),
            ("public", "internal", "confidential"),
            ("raw", "curated"),
            (True, False),
            ("true", "false"),
            ("true", "false"),
        )
    ):
        name = f"t{n}"
        labels = {"domain": dom, "sensitivity": sens, "zone": zone, "tenant": "sales" if member else "other",
                  "regulation:gdpr": gdpr}  # fmt: skip
        cols = {"a": {"regulation:pii": "false"}, "b": {"regulation:pii": pii}}
        ours_tables.append(Table(name, labels, cols))
        tlab = {"lh:domain": dom, "lh:sens": sens, "lh:gdpr": yn[gdpr]}
        if member:
            tlab["lh:tenant:sales"] = "member"
        theirs_tables.append(
            {"zone": zone, "catalog_id": f"cat-{zone}", "database": "sales", "name": name,
             "table_labels": tlab,
             "column_labels": {c: {**tlab, "lh:pii": yn[cl["regulation:pii"]]} for c, cl in cols.items()}}
        )  # fmt: skip
    desired = {"tenant": "sales", "mappings": mappings}
    ours = {
        (
            ("DATABASE", f"cat-{g.zone}", "sales", None, None)
            if g.table is None
            else ("TABLE", f"cat-{g.zone}", "sales", g.table, tuple(sorted(g.columns or ()))),
            g.permissions,
            g.condition,
        )
        for g in desired_grants(desired, ours_tables)
    }
    theirs = released.desired_grants({**state, "mappings": mappings}, theirs_tables)
    assert ours == theirs
    assert len(theirs) > 20  # the lattice reaches every mapping


def test_check_desired() -> None:
    plan: dict[str, Any] = {
        "tenant": "sales",
        "method": "native_grant",
        "mappings": [{"name": "m", "source_rules": ["R"], **MAPPING}],
        "I6": {"status": "proved"},
    }
    good = desired_from_plan(plan)
    assert good["mappings"]["m"]["eligible_principals"] == sorted(MAPPING["eligible_principals"])
    assert check_desired(good, plan, None) == []
    # as the module renders it: every field, defaults filled in, lists sorted, other keys
    rendered: dict[str, Any] = {
        "version": 1, "tenant": "sales", "eligibility_tag": "lakehouse:abac-eligible:sales",
        "account_id": "111122223333", "zones": {"consumption": {}, "raw": {}},
        "mappings": {"m": {**{k: v for k, v in MAPPING.items() if k not in ("method", "trusted_tag_sources")},
                           "zones": ["consumption", "raw"], "regulations": [], "row_filter": None,
                           "eligible_principals": sorted(MAPPING["eligible_principals"], reverse=True)}},
    }  # fmt: skip
    unzoned = {**plan, "mappings": [{"name": "m", "source_rules": ["R"], **MAPPING, "zones": None}]}
    assert check_desired(rendered, unzoned, None) == []
    bad = {
        "tenant": "acme",
        "eligibility_tag": "lakehouse:abac-eligible:acme",
        "mappings": {"m": {**MAPPING, "domains": ["sales", "hr"]}, "extra": MAPPING},
    }
    problems = check_desired(bad, plan, None)
    assert any("tenant 'acme'" in p for p in problems)
    assert any("eligibility_tag" in p for p in problems)
    assert any("extra is not proved" in p for p in problems)
    assert any("m differs from the proved one (domains)" in p for p in problems)
    assert any("lacks the proved mapping m" in p for p in check_desired({"tenant": "sales"}, plan, None))
    acct = {"attribute_mappings": {"extra": MAPPING}}  # proved through the account state
    assert check_desired({"tenant": "sales", "mappings": {"m": MAPPING, "extra": MAPPING}}, plan, acct) == []
    # the plan's proofs must have passed (PR #18 review): equal mappings are not enough
    for unproved, why in (
        ({"I6": None}, "I6 is not run"),
        ({"I6": {"status": "refuted"}}, "I6 is refuted"),
        ({"tenant_isolation": {"status": "refuted"}}, "tenant isolation is refuted"),
        ({"reconciler": {"status": "refuted"}}, "the reconciler proof is refuted"),
    ):
        assert check_desired(good, {**plan, **unproved}, None) == [f"the plan is not proved: {why}"]


# --------------------------------------------------------------------------- proof


@pytest.fixture(scope="module")
def plan(toolchain: Toolchain) -> LakehousePlan:
    return translate(
        toolchain, F / "schema.cedarschema", F / "policies.cedar", F / "entities.json",
        (F / "lakehouse.yaml").read_text(),
    )  # fmt: skip


@pytest.mark.toolchain
def test_reconciler_algorithm_is_proved(plan: LakehousePlan, tmp_path: Path) -> None:
    rp = plan.reconciler
    assert rp is not None and rp.status is ProofStatus.PROVED, rp and rp.mismatches
    assert rp.tables == 9 and rp.grants > 0 and rp.mismatches == [] and rp.narrower == []
    plan.write(tmp_path)
    doc = json.loads((tmp_path / lht.RECONCILER).read_text())
    assert doc["format"] == RECONCILER_FORMAT and doc["status"] == "proved"
    assert (tmp_path / lht.tfvars_path("sales")).is_file()


@pytest.mark.toolchain
def test_a_reconciler_ignoring_regulations_is_refuted(
    toolchain: Toolchain, plan: LakehousePlan, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = rc.matches

    def buggy(m: Any, tenant: str, tv: str, labels: Any) -> bool:  # forgets the regulation rule
        return real(m, tenant, tv, {k: v for k, v in labels.items() if not k.startswith("regulation:")})

    monkeypatch.setattr(rc, "matches", buggy)
    src = lht.load_source(
        toolchain, F / "schema.cedarschema", F / "policies.cedar", F / "entities.json",
        lht.lakeformation_text(yaml.safe_load((F / "lakehouse.yaml").read_text())),
    )  # fmt: skip
    lat = lht._lattice_of(src)  # pyright: ignore[reportPrivateUsage]
    rp = rc.prove_reconciler(
        toolchain, plan.config, src, desired_from_plan(plan.to_json()), lht.render_model(plan, src),
        (lat.keys, lat.col_keys, lat.points, lat.columns, lat.entities),
    )  # fmt: skip
    assert rp.status is ProofStatus.REFUTED
    assert rp.mismatches and all("the reconciler allows, the model does not" in x for x in rp.mismatches)


# --------------------------------------------------------------------------- CLI and report


@pytest.mark.toolchain
def test_desired_cli(plan: LakehousePlan, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    plan.write(tmp_path / "plan")
    desired = tmp_path / "desired.json"
    assert main(["lakehouse", "desired", "--plan", str(tmp_path / "plan"), "--out", str(desired)]) == 0
    doc = json.loads(desired.read_text())
    assert doc["tenant"] == "sales" and set(doc["mappings"]) == {m.name for m in plan.mappings}
    check = ["lakehouse", "check-desired", "--plan", str(tmp_path / "plan"), "--desired", str(desired)]
    assert main(check) == 0
    doc["mappings"]["hand_made"] = MAPPING
    desired.write_text(json.dumps(doc))
    assert main(check) == EXIT_UNSOUND
    assert "hand_made is not proved" in capsys.readouterr().out


@pytest.mark.toolchain
def test_report_attests_desired_json(toolchain: Toolchain, plan: LakehousePlan, tmp_path: Path) -> None:
    for f in ("schema.cedarschema", "policies.cedar", "entities.json", "invariants.yaml", "lakehouse.yaml"):
        (tmp_path / f).write_text((F / f).read_text())
    (tmp_path / "I_pii.cedar").write_text((F / "I_pii.cedar").read_text())
    (tmp_path / "desired.json").write_text(json.dumps(desired_from_plan(plan.to_json())))
    text = (
        (F / "authztools.yaml")
        .read_text()
        .replace(
            "lakehouse: {kind: lakehouse-abac, config: lakehouse.yaml}",
            "lakehouse: {kind: lakehouse-abac, config: lakehouse.yaml, desired: desired.json}",
        )
    )
    (tmp_path / "authztools.yaml").write_text(text)
    out = tmp_path / "out"
    r = generate(toolchain, load_report_config(tmp_path / "authztools.yaml"), out)
    recon = next(p for p in r["properties"] if p["id"] == "RECON.lakehouse")
    assert recon["result"] == "holds" and recon["meets_requirement"] is True
    assert r["verdict"]["status"] == "pass", r["verdict"]
    assert any(s.endswith("desired.json") for s in subjects(r, out))
    (tmp_path / "desired.json").write_text(
        json.dumps({"tenant": "sales", "mappings": {"hand_made": MAPPING}})
    )
    r2 = generate(toolchain, load_report_config(tmp_path / "authztools.yaml"), tmp_path / "out2")
    assert any(f["rule_id"] == "lakehouse/desired-mismatch" for f in r2["findings"])
    assert r2["verdict"]["status"] == "fail"  # an unproved mapping in the reconciler package


@pytest.mark.toolchain
def test_report_refutes_a_wrong_reconciler(
    toolchain: Toolchain, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = rc.matches

    def buggy(m: Any, tenant: str, tv: str, labels: dict[str, str]) -> bool:
        return real(m, tenant, tv, {k: v for k, v in labels.items() if k != "regulation:pii"})

    monkeypatch.setattr(rc, "matches", buggy)
    r = generate(toolchain, load_report_config(F / "authztools.yaml"), tmp_path / "out")
    recon = next(p for p in r["properties"] if p["id"] == "RECON.lakehouse")
    assert recon["result"] == "violated" and recon["counterexamples"][0]["kind"] == "target-exceeds-source"
    assert r["verdict"]["status"] == "fail"
    assert not (tmp_path / "out" / "plans" / "lakehouse" / lht.tfvars_path("sales")).exists()  # withheld

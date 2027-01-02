"""lakehouse-abac target: terraform-aws-lakehouse attribute mappings from the
policy, proved against the module's semantics (authztools-ngl.4, ADR-0004)."""

from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import yaml

from authztools.cli import EXIT_REFUSED, main
from authztools.report.attest import subjects
from authztools.report.run import generate
from authztools.report.run import load_config as load_report_config
from authztools.toolchain import ProofStatus, Toolchain
from authztools.translate.lakehouse import translator as lht
from authztools.translate.lakehouse.config import LakehouseError, lakeformation_text, load_config
from authztools.translate.lakehouse.translator import (
    AttributeMapping,
    LakehousePlan,
    specialise,
    tfvars_path,
    translate,
)
from golden_cases import REPO

F = REPO / "tests" / "fixtures" / "lakehouse"
CONFIG = (F / "lakehouse.yaml").read_text()
IDP = "arn:aws:iam::111122223333:saml-provider/corp-idp"
ROLES = ["arn:aws:iam::111122223333:role/analyst", "arn:aws:iam::111122223333:role/analyst_eu"]


def test_specialise_replaces_reads_of_one_principal_attribute() -> None:
    dept = {".": {"left": {"Var": "principal"}, "attr": "department"}}
    other = {".": {"left": {"Var": "principal"}, "attr": "level"}}
    res = {".": {"left": {"Var": "resource"}, "attr": "department"}}
    est = {"staticPolicies": {"p": {"conditions": [{"body": {"&&": {"left": dept, "right": [other, res]}}},
           {"body": {"has": {"left": {"Var": "principal"}, "attr": "department"}}}]}}}  # fmt: skip
    got = specialise(est, "department", {"__entity": {"type": "Department", "id": "sales"}})
    cond = got["staticPolicies"]["p"]["conditions"]
    assert cond[0]["body"]["&&"]["left"] == {"Value": {"__entity": {"type": "Department", "id": "sales"}}}
    assert cond[0]["body"]["&&"]["right"] == [other, res]  # other attributes and the resource stay
    assert cond[1]["body"] == {"Value": True}


# --------------------------------------------------------------------------- config


@pytest.fixture(scope="module")
def schema_json(toolchain: Toolchain) -> dict[str, Any]:
    return toolchain.cedar.translate_schema(F / "schema.cedarschema")


@pytest.mark.toolchain
def test_config_loads(schema_json: dict[str, Any]) -> None:
    c = load_config(CONFIG, schema_json)
    assert (c.tenant, c.method, c.zones, c.actions) == (
        "sales",
        "native_grant",
        ("consumption",),
        ("read", "describe"),
    )
    assert c.regulations == {"pii": "regulation_pii"} and c.tag("domain").kind == "enum"
    st = c.session["department"]
    assert (st.key, st.source, st.drives) == ("Department", IDP, "domain")
    assert (
        st.literal("Marketing") == 'Department::"marketing"'
        and c.session["level"].literal("Senior") == '"senior"'
    )
    assert yaml.safe_load(lakeformation_text(yaml.safe_load(CONFIG)))["role_type"] == "Role"


@pytest.mark.toolchain
@pytest.mark.parametrize(
    ("old", "new", "why"),
    [
        ("tenant: sales\n", "", "`tenant`"),
        ("role_type: Role ", "# ", "role_type is required"),
        ('  "regulation:pii"', "  tenant_id", "label 'tenant_id'"),
        ("  sensitivity:\n    level: table", "  sens:\n    level: table", "label 'sens'"),
        ("    drives: sensitivity\n", "    drives: domain\n", "both drive domain"),
        ("    values: {Senior: senior, Junior: junior}\n", "", "String attribute needs `values`"),
        ("Marketing: marketing, HR", "Marketing: marketing, Ops: ops, HR", "'ops' is not one of Department"),
        ("    key: Department\n", "    key: aws:Department\n", "not reserved"),
        ("method: native_grant", "method: magic", "method must be one of"),
        (f'    source: "{IDP}"\n    drives: domain', "    drives: domain", "`source` is required"),
    ],
)  # fmt: skip
def test_config_refusals(schema_json: dict[str, Any], old: str, new: str, why: str) -> None:
    assert old in CONFIG
    with pytest.raises(LakehouseError, match=why):
        load_config(CONFIG.replace(old, new, 1), schema_json)


# --------------------------------------------------------------------------- translation


def _translate(tc: Toolchain, config: str = CONFIG) -> LakehousePlan:
    return translate(tc, F / "schema.cedarschema", F / "policies.cedar", F / "entities.json", config)


@pytest.fixture(scope="module")
def plan(toolchain: Toolchain) -> LakehousePlan:
    return _translate(toolchain)


@pytest.mark.toolchain
def test_mappings_are_proved(plan: LakehousePlan) -> None:
    assert plan.i6 is ProofStatus.PROVED and plan.i6_failing == []
    assert plan.completeness is not None and plan.completeness["lf_allows_source_denies"] == []
    tf = plan.tfvars()["abac_attribute_mappings"]["sales"]
    internal = next(
        m for m in tf.values() if m["label"] == "domain" and m["sensitivity_values"] == ["public", "internal"]
    )
    assert internal["values"] == {
        "Finance": ["finance"],
        "Marketing": ["sales", "marketing"],
        "Sales": ["sales"],
    }
    assert internal["eligible_principals"] == ROLES  # both roles get the same mapping, merged
    assert internal["regulations"] == []  # PII columns are never read
    assert (internal["method"], internal["zones"], internal["trusted_tag_sources"]) == (
        "native_grant",
        ["consumption"],
        [IDP],
    )
    assert "HR" not in internal["values"]
    assert all(m["session_tag_key"] in ("Department", "Level") for m in tf.values())


@pytest.mark.toolchain
def test_unexpressible_rules_are_reported(plan: LakehousePlan) -> None:
    status = {r["rule"]: r["status"] for r in plan.report}
    assert status["DEPT.table"] == status["DEPT.column"] == status["PII"] == "translated"
    assert status["SENIOR.table"] == status["SENIOR.column"] == "translated"
    assert status["WRITE"] == "untranslatable"
    assert plan.completeness is not None
    # PII columns: describe is allowed, read is not; a mapping grants both or neither
    assert plan.completeness["source_allows_lf_denies"] == ['alice describe Column::"sales.customers.email"']


@pytest.mark.toolchain
def test_tfvars_written_only_for_proved_mappings(
    toolchain: Toolchain, plan: LakehousePlan, tmp_path: Path
) -> None:
    plan.write(tmp_path / "ok")
    f = tmp_path / "ok" / tfvars_path("sales")
    assert json.loads(f.read_text()) == plan.tfvars()
    assert json.loads((tmp_path / "ok" / "lakehouse-plan.json").read_text())["format"] == lht.FORMAT
    # Widen a mapping by hand: HR may read internal finance data. I6 refutes it and no tfvars is written.
    src = lht.load_source(
        toolchain, F / "schema.cedarschema", F / "policies.cedar", F / "entities.json",
        lakeformation_text(yaml.safe_load(CONFIG)),
    )  # fmt: skip
    m = next(
        m
        for m in plan.mappings
        if m.label == "domain" and not m.require and ("regulation_pii", ("false",)) in m.statics
    )
    bad = replace(m, values=(*m.values, ("HR", ("finance",))))
    widened = LakehousePlan(
        plan.config, [bad if x is m else x for x in plan.mappings], plan.report, plan.gaps
    )
    widened.model = lht.render_model(widened, src)
    widened.bindings = plan.bindings
    lht.prove_i6(toolchain, widened, src, F / "schema.cedarschema", F / "policies.cedar", tmp_path)
    assert widened.i6 is ProofStatus.REFUTED and widened.i6_counterexamples
    widened.write(tmp_path / "ok")
    assert not f.exists()


@pytest.mark.toolchain
def test_cli(toolchain: Toolchain, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    del toolchain
    base = ["translate", "lakehouse-abac", "--schema", str(F / "schema.cedarschema"), "--policies",
            str(F / "policies.cedar"), "--entities", str(F / "entities.json")]  # fmt: skip
    assert main([*base, "--config", str(F / "lakehouse.yaml"), "--out", str(tmp_path / "ok")]) == 0
    assert "I6 (lakehouse model + bindings => source): proved" in capsys.readouterr().out
    assert (tmp_path / "ok" / tfvars_path("sales")).is_file()
    bad = tmp_path / "bad.yaml"
    bad.write_text(CONFIG.replace("tenant: sales\n", ""))
    assert main([*base, "--config", str(bad), "--out", str(tmp_path / "bad")]) == EXIT_REFUSED


@pytest.mark.toolchain
def test_report_attests_the_generated_tfvars(toolchain: Toolchain, tmp_path: Path) -> None:
    out = tmp_path / "out"
    r = generate(toolchain, load_report_config(F / "authztools.yaml"), out)
    assert next(p for p in r["properties"] if p["id"] == "I6.lakehouse")["result"] == "holds"
    assert "plans/lakehouse/" + tfvars_path("sales") in subjects(r, out)
    assumptions: list[dict[str, Any]] = r["assumptions"]
    assert {"T-LH.lakehouse", "T-LH-SESSION.lakehouse", "T-LH-ACCOUNT.lakehouse"} <= {
        a["id"] for a in assumptions
    }
    t = r["targets"][0]
    assert t["kind"] == "lakehouse-abac" and [u["rule"] for u in t["untranslatable"]] == ["WRITE"]
    assert t["untranslatable"][0]["acknowledged"] is True


# --------------------------------------------------------------------------- ngl.5: combined attributes


def _reprove(
    tc: Toolchain, plan: LakehousePlan, mappings: list[AttributeMapping], work: Path
) -> LakehousePlan:
    src = lht.load_source(
        tc, F / "schema.cedarschema", F / "policies.cedar", F / "entities.json",
        lakeformation_text(yaml.safe_load(CONFIG)),
    )  # fmt: skip
    p = LakehousePlan(plan.config, mappings, plan.report, plan.gaps)
    p.model, p.bindings = lht.render_model(p, src), plan.bindings
    lht.prove_i6(tc, p, src, F / "schema.cedarschema", F / "policies.cedar", work)
    return p


@pytest.mark.toolchain
def test_combined_attributes_compile_to_one_condition(plan: LakehousePlan) -> None:
    (m,) = [m for m in plan.mappings if m.require]
    assert (m.attribute, m.label, m.values, m.require) == (
        "department", "domain", (("Sales", ("sales",)),), (("level", ("Senior",)),)
    )  # fmt: skip
    assert set(m.source_rules) == {"SENIOR.table", "SENIOR.column"}
    tf = plan.tfvars()["abac_attribute_mappings"]["sales"][m.name]
    assert tf["require_session_tags"] == {"Level": ["Senior"]} and tf["sensitivity_values"] == [
        "confidential"
    ]
    assert 'principal.department == Department::"sales" && principal.level == "senior"' in plan.model
    assert not any("depend on" in g for g in plan.gaps)


@pytest.mark.toolchain
def test_split_mappings_over_grant_and_are_refuted(
    toolchain: Toolchain, plan: LakehousePlan, tmp_path: Path
) -> None:
    (m,) = [m for m in plan.mappings if m.require]
    rest = [x for x in plan.mappings if x is not m]
    # Department=Sales alone: junior sales staff would read confidential sales data.
    dept = _reprove(toolchain, plan, [*rest, replace(m, require=())], tmp_path)
    assert dept.i6 is ProofStatus.REFUTED
    # Level=Senior alone, limited to the sales domain: senior staff of any department would read it.
    lvl = replace(m, attribute="level", label="sensitivity", values=(("Senior", ("confidential",)),),
                  statics=(("domain", ("sales",)), ("regulation_pii", ("false",))), require=())  # fmt: skip
    split = _reprove(toolchain, plan, [*rest, lvl], tmp_path)
    assert split.i6 is ProofStatus.REFUTED
    assert _reprove(toolchain, plan, plan.mappings, tmp_path).i6 is ProofStatus.PROVED


@pytest.mark.toolchain
def test_attribute_role_fails_closed_on_combined_attributes(toolchain: Toolchain) -> None:
    p = _translate(toolchain, CONFIG.replace("method: native_grant", "method: attribute_role"))
    assert p.i6 is ProofStatus.PROVED and not any(m.require for m in p.mappings)
    assert any("needs method native_grant" in g for g in p.gaps)
    assert {r["rule"]: r["status"] for r in p.report}["SENIOR.table"] == "not-granted"


# --------------------------------------------------------------------------- ngl.6: encodings

E = REPO / "tests" / "fixtures" / "lakehouse-encodings"
ECONFIG = (E / "lakehouse.yaml").read_text()
SENS = "    drives: sensitivity\n"
REGION = f'  region:\n    key: Region\n    source: "{IDP}"\n    drives: domain\n  clearance:'


@pytest.fixture(scope="module")
def enc_schema(toolchain: Toolchain) -> dict[str, Any]:
    return toolchain.cedar.translate_schema(E / "schema.cedarschema")


@pytest.mark.toolchain
def test_set_and_rank_encodings(enc_schema: dict[str, Any]) -> None:
    c = load_config(ECONFIG, enc_schema)
    d, r = c.session["domains"], c.session["clearance"]
    assert d.literal("SalesMarketing") == '[Domain::"marketing", Domain::"sales"]'
    assert dict(r.values) == {"public": 0, "internal": 1, "confidential": 2}  # sensitivity names by default
    ranks = ECONFIG.replace(
        "    drives: sensitivity\n", "    drives: sensitivity\n    values: {L1: 1, Top: confidential}\n"
    )
    assert dict(load_config(ranks, enc_schema).session["clearance"].values) == {"L1": 1, "Top": 2}


@pytest.mark.toolchain
@pytest.mark.parametrize(
    ("old", "new", "why"),
    [
        ("    drives: domain\n", "    drives: domain\n    encoding: per_member\n", "FR-004"),
        ("      Sales: [sales]\n", "      Sales: [sales, hr]\n", "'hr' is not one of Domain"),
        ("      Sales: [sales]\n", "      Sales: sales\n", "non-empty list"),
        (SENS, SENS + "    values: {Top: secret}\n", "neither an integer"),
        ("  clearance:", REGION, "type Record"),
    ],
)  # fmt: skip
def test_encoding_refusals(enc_schema: dict[str, Any], old: str, new: str, why: str) -> None:
    assert old in ECONFIG
    with pytest.raises(LakehouseError, match=why):
        load_config(ECONFIG.replace(old, new, 1), enc_schema)


@pytest.mark.toolchain
def test_long_needs_values_unless_it_drives_sensitivity(enc_schema: dict[str, Any]) -> None:
    # swap the driven labels: clearance now drives domain, so the sensitivity names do not apply
    text = ECONFIG.replace("drives: domain", "drives: DOM").replace("drives: sensitivity", "drives: domain")
    with pytest.raises(LakehouseError, match="Long attribute needs `values`"):
        load_config(text.replace("drives: DOM", "drives: sensitivity"), enc_schema)


@pytest.mark.toolchain
def test_encoded_mappings_are_proved(toolchain: Toolchain) -> None:
    p = translate(toolchain, E / "schema.cedarschema", E / "policies.cedar", E / "entities.json", ECONFIG)
    assert p.i6 is ProofStatus.PROVED and p.gaps == []
    assert p.completeness is not None
    assert p.completeness["source_allows_lf_denies"] == p.completeness["lf_allows_source_denies"] == []
    tf = p.tfvars()["abac_attribute_mappings"]["sales"]
    by_set = {m["require_session_tags"]["Domains"][0]: m for m in tf.values()}
    assert set(by_set) == {"Sales", "SalesMarketing", "All"}
    # rank downward closure: clearance internal -> public and internal
    assert by_set["Sales"]["values"]["internal"] == ["public", "internal"]
    assert by_set["SalesMarketing"]["domains"] == ["sales", "marketing"] and "domains" not in by_set["All"]


@pytest.mark.toolchain
def test_lint_l9_rejects_unencodable_session_tags(toolchain: Toolchain, tmp_path: Path) -> None:
    from authztools.lint.cedar import LintConfig, lint, session_tags  # noqa: PLC0415

    cfg_text = ECONFIG.replace("  clearance:", REGION)
    pol = tmp_path / "p.cedar"
    pol.write_text(
        (E / "policies.cedar").read_text()
        + '\n@id("EU")\npermit (principal is User, action == Action::"read", resource is Table)\n'
        'when { principal has region && principal.region.code == "eu" };\n'
    )
    st = session_tags(cfg_text)
    assert st is not None and st.lakehouse == cfg_text
    found = [
        loc.finding for loc in lint(toolchain, E / "schema.cedarschema", pol, None, LintConfig(session=st))
    ]
    l9 = [f for f in found if f.code == "L9"]
    assert [f.subject for f in l9] == ["EU"] and "type Record" in l9[0].message
    assert not [f for f in found if f.code == "L9" and f.subject != "EU"]
    cfg = tmp_path / "lakehouse.yaml"
    cfg.write_text(cfg_text)
    args = ["lint", "cedar", "--schema", str(E / "schema.cedarschema"), "--policies", str(pol)]
    assert main([*args, "--lakeformation-config", str(cfg)]) == 1
    assert (
        main([*args[:-1], str(E / "policies.cedar"), "--lakeformation-config", str(E / "lakehouse.yaml")])
        == 0
    )


# --------------------------------------------------------------------------- ngl.7: tenant and zone

T = REPO / "tests" / "fixtures" / "lakehouse-tenants"
TCONFIG = (T / "lakehouse.yaml").read_text()
TENANT_TAG = "  tenant: {key: Tenant, source: x, drives: domain}\n"


@pytest.fixture(scope="module")
def tenants(toolchain: Toolchain) -> LakehousePlan:
    return translate(toolchain, T / "schema.cedarschema", T / "policies.cedar", T / "entities.json", TCONFIG)


@pytest.mark.toolchain
@pytest.mark.parametrize(
    ("old", "new", "why"),
    [
        ("tenant: acme\n", "tenant: initech\n", "'initech' is not a value of the tenant label"),
        ("zones: [consumption]", "zones: [curated]", r"zones \['curated'\] are not values"),
        ("session_tags:\n", "session_tags:\n" + TENANT_TAG, "never from a session tag"),
    ],
)  # fmt: skip
def test_isolation_config_refusals(toolchain: Toolchain, old: str, new: str, why: str) -> None:
    assert old in TCONFIG
    with pytest.raises(LakehouseError, match=why):
        load_config(TCONFIG.replace(old, new, 1), toolchain.cedar.translate_schema(T / "schema.cedarschema"))


@pytest.mark.toolchain
def test_mappings_stay_in_the_tenant_and_its_zones(tenants: LakehousePlan) -> None:
    assert tenants.i6 is ProofStatus.PROVED and tenants.tenant is ProofStatus.PROVED
    (m,) = tenants.tfvars()["abac_attribute_mappings"]["acme"].values()
    assert m["zones"] == ["consumption"] and "tenant" not in json.dumps(m)  # the module adds the tenant term
    assert '[Tenant::"acme"].contains(resource.database.tenant)' in tenants.model
    # the source also allows globex and raw-zone data; that is not acme's gap
    assert tenants.completeness is not None and tenants.completeness["source_allows_lf_denies"] == []
    assert {r[3] for r in tenants.allowed} == {
        "acme_sales.t",
        "acme_sales.t.c",
        "acme_finance.t",
        "acme_finance.t.c",
    }


@pytest.mark.toolchain
def test_cross_tenant_mapping_is_refuted(
    toolchain: Toolchain, tenants: LakehousePlan, tmp_path: Path
) -> None:
    src = lht.load_source(
        toolchain, T / "schema.cedarschema", T / "policies.cedar", T / "entities.json",
        lakeformation_text(yaml.safe_load(TCONFIG)),
    )  # fmt: skip
    (m,) = tenants.mappings
    wide = replace(
        m, statics=tuple((k, ("acme", "globex")) if k == "tenant" else (k, v) for k, v in m.statics)
    )
    p = LakehousePlan(tenants.config, [wide], tenants.report, tenants.gaps)
    p.model, p.bindings, p.envelope = lht.render_model(p, src), tenants.bindings, tenants.envelope
    lht.prove_i6(toolchain, p, src, T / "schema.cedarschema", T / "policies.cedar", tmp_path)
    lht.prove_tenant(toolchain, p, src, T / "schema.cedarschema", tmp_path)
    # the source has no tenant concept, so I6 still holds: only the invariant catches it
    assert p.i6 is ProofStatus.PROVED and p.tenant is ProofStatus.REFUTED and p.tenant_failing
    p.write(tmp_path / "out")
    assert not (tmp_path / "out" / tfvars_path("acme")).exists()


@pytest.mark.toolchain
def test_lint_l10_refuses_tenant_from_principal_attributes(toolchain: Toolchain, tmp_path: Path) -> None:
    from authztools.lint.cedar import LintConfig, lint, session_tags  # noqa: PLC0415

    st = session_tags(TCONFIG)
    assert st is not None and dict(st.isolation) == {"tenant": "tenant", "zone": "zone"}
    pol = tmp_path / "p.cedar"
    pol.write_text((T / "policies.cedar").read_text() + (T / "cross_tenant.cedar").read_text())
    found = [
        loc.finding for loc in lint(toolchain, T / "schema.cedarschema", pol, None, LintConfig(session=st))
    ]
    l10 = [f for f in found if f.code == "L10"]
    assert {f.subject for f in l10} == {"SAME-TENANT"} and len(l10) == 2
    assert any("resource's tenant" in f.message for f in l10)
    ok = lint(toolchain, T / "schema.cedarschema", T / "policies.cedar", None, LintConfig(session=st))
    assert not [loc for loc in ok if loc.finding.severity == "error"]


@pytest.mark.toolchain
def test_report_proves_the_tenant_invariant(toolchain: Toolchain, tmp_path: Path) -> None:
    r = generate(toolchain, load_report_config(T / "authztools.yaml"), tmp_path / "out")
    results = {p["id"]: p["result"] for p in r["properties"]}
    assert results["TENANT.lakehouse"] == results["I6.lakehouse"] == "holds"
    assert r["verdict"]["status"] == "pass"


# --------------------------------------------------------------------------- ngl.8: untranslatable rules

R = REPO / "tests" / "fixtures" / "lakehouse-reference"


def test_fold_is_exact() -> None:
    v = {"Value": True}
    unknown = {".": {"left": {"Var": "principal"}, "attr": "employment"}}
    cmp = {">=": {"left": {"Value": 0}, "right": {"Value": 2}}}
    est = {"staticPolicies": {"p": {"conditions": [
        {"kind": "when", "body": {"&&": {"left": {"==": {"left": unknown, "right": v}}, "right": cmp}}},
        {"kind": "unless", "body": {"&&": {"left": unknown, "right": cmp}}},
        {"kind": "when", "body": {"!": {"arg": {"||": {"left": unknown, "right": {"Value": True}}}}}},
    ]}}}  # fmt: skip
    assert lht.fold(est)["staticPolicies"] == {}  # pruned: its first `when` is false
    c = lht.fold(est, prune=False)["staticPolicies"]["p"]["conditions"]
    assert c[0]["body"] == {"Value": False}  # top-level `when` conjunct false: the policy cannot apply
    assert c[1]["body"] == {"&&": {"left": unknown, "right": {"Value": False}}}  # unless: an error matters
    assert c[2]["body"] == {
        "!": {"arg": {"||": {"left": unknown, "right": {"Value": True}}}}
    }  # `x || true` kept


@pytest.fixture(scope="module")
def reference_out(toolchain: Toolchain, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """One report run over the reference data plane, acknowledging the untranslatable rules."""
    out = tmp_path_factory.mktemp("ref")
    generate(toolchain, load_report_config(R / "authztools.yaml"), out)
    return out


@pytest.fixture(scope="module")
def reference(reference_out: Path) -> dict[str, Any]:
    return json.loads((reference_out / "report.json").read_text())


@pytest.mark.toolchain
def test_reference_untranslatable_rules_are_acknowledged(reference: dict[str, Any]) -> None:
    (t,) = reference["targets"]
    u = {x["rule"]: x for x in t["untranslatable"]}
    assert set(u) == {"P3", "P4", "P5"}  # P6 (employment) is translated: a condition-only tag (ngl.15)
    assert all(x["acknowledged"] for x in u.values())
    assert u["P4"]["handling"] == "folded-fail-closed" and "row filter" in u["P4"]["detail"]  # D6
    assert u["P3"]["reasons"] == ["end-user-attribute"] and "pii_access" in u["P3"]["detail"]  # D7
    assert u["P5"]["handling"] == "omitted-permit" and "read-only" in u["P5"]["detail"]  # write
    results = {p["id"]: p["result"] for p in reference["properties"]}
    assert results["I6.lakehouse"] == "holds" and reference["verdict"]["status"] == "pass"
    # L8 on the folded, acknowledged rules is a warning, not an error
    l8 = [f for f in reference["findings"] if f["rule_id"] == "L8"]
    assert l8 and all(f["level"] == "warning" for f in l8)


@pytest.mark.toolchain
def test_reference_verdict_fails_without_acknowledgement(reference: dict[str, Any]) -> None:
    from authztools.report.build import verdict  # noqa: PLC0415

    (t,) = reference["targets"]
    bare = json.loads(json.dumps(reference))
    for x in bare["targets"][0]["untranslatable"]:
        x["acknowledged"] = False
    v = verdict(bare["properties"], bare["targets"], bare["findings"])
    assert v["status"] == "fail"
    assert {r["ref"] for r in v["reasons"] if r["code"] == "untranslatable-unacknowledged"} == {
        f"lakehouse:{x['rule']}" for x in t["untranslatable"]
    }


@pytest.mark.toolchain
def test_reference_mappings_fold_rows_and_gates_closed(reference_out: Path) -> None:
    plan = json.loads((reference_out / "plans" / "lakehouse" / "lakehouse-plan.json").read_text())
    assert plan["I6"]["status"] == "proved"
    assert plan["I6"]["completeness"]["lf_allows_source_denies"] == []
    tf = json.loads((reference_out / "plans" / "lakehouse" / tfvars_path("corp")).read_text())
    maps = list(tf["abac_attribute_mappings"]["corp"].values())
    assert all("pii" not in m["regulations"] for m in maps)  # never pii (P3) data
    # regional data only to sessions seeing every region: P4 filters rows for the others (ngl.13)
    regional = [m for m in maps if "regional" in m["regulations"]]
    assert regional and all(m["require_session_tags"]["Regions"] == ["All"] for m in regional)
    assert all(m.get("require_session_tags", {}).get("Regions") in (None, ["All"]) for m in maps)
    # P6: confidential data only for employees, through the condition-only Employment tag (ngl.15)
    conf = [m for m in maps if any("confidential" in v for v in m["values"].values())]
    assert conf and all(m["require_session_tags"]["Employment"] == ["Employee"] for m in conf)
    sales = next(m for m in maps if m.get("require_session_tags") == {"Domains": ["Sales"]})
    assert sales["domains"] == ["sales"] and sales["values"]["internal"] == [
        "internal"
    ]  # no Employment needed
    plan_rules = {x["rule"]: x["status"] for x in plan["translation_report"]}
    assert plan_rules["P6.table"] == plan_rules["P6.row"] == "translated"
    assert any("some rows are restricted" in g for g in plan["completeness_gaps"])


# --------------------------------------------------------------------------- ngl.15: condition-only tags


@pytest.mark.toolchain
def test_condition_only_tags(toolchain: Toolchain) -> None:
    schema = toolchain.cedar.translate_schema(R / "schema.cedarschema")
    text = (R / "lakehouse.yaml").read_text()
    c = load_config(text, schema)
    assert c.session["employment"].drives is None and c.session["employment"].key == "Employment"
    # a condition-only tag does not take a label, so it never conflicts with a driving tag
    assert {st.drives for st in c.session.values()} == {"domain", "sensitivity", None}
    with pytest.raises(LakehouseError, match="or omitted for a condition-only tag"):
        load_config(text.replace("    key: Employment ", "    drives: zone\n    key: Employment "), schema)


def test_folding_compares_sets_as_sets() -> None:
    """PR #18 review: Cedar set equality ignores order and duplicates; booleans are not integers."""
    from authztools.translate.lakehouse.translator import _same  # pyright: ignore[reportPrivateUsage]  # noqa: PLC0415

    s, m = {"__entity": {"type": "D", "id": "sales"}}, {"__entity": {"type": "D", "id": "marketing"}}
    assert _same([m, s], [s, m]) and _same([m, s, s], [s, m])
    assert not _same([s], [s, m])
    assert not _same(True, 1) and not _same([True], [1])


@pytest.mark.toolchain
def test_native_grant_mappings_reach_every_eligible_role(toolchain: Toolchain, tmp_path: Path) -> None:
    """authztools-1tm: the released reconciler grants to IAMPrincipals with one eligibility tag per
    tenant, so a mapping the source allows only one role is not granted (the others would get it)."""
    pol = re.sub(
        r'(@id\("SENIOR\.(?:table|column)"\)\npermit \()principal is User',
        r'\1principal in Role::"analyst"',
        (F / "policies.cedar").read_text(),
    )
    assert pol.count('principal in Role::"analyst"') == 2
    (tmp_path / "policies.cedar").write_text(pol)
    p = translate(
        toolchain, F / "schema.cedarschema", tmp_path / "policies.cedar", F / "entities.json", CONFIG
    )
    assert p.i6 is ProofStatus.PROVED, p.i6_failing
    assert all(set(m.roles) == {"analyst", "analyst_eu"} for m in p.mappings)
    assert not any(m.require for m in p.mappings)  # the senior mapping is analyst-only: dropped
    assert any("native_grant reaches every eligible principal" in g and "analyst_eu" in g for g in p.gaps)

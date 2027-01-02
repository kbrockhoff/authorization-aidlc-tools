"""Lakehouse account state and drift: grants outside the generated mappings (authztools-ngl.9)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from authztools.cli import EXIT_UNSOUND, main
from authztools.toolchain import ProofStatus, Toolchain
from authztools.translate.lakehouse.account import from_module, load_account
from authztools.translate.lakehouse.config import LakehouseError
from authztools.translate.lakehouse.drift import drift, load_permissions, marker
from authztools.translate.lakehouse.reconciler import condition
from authztools.translate.lakehouse.translator import LakehousePlan, translate
from golden_cases import REPO

F = REPO / "tests" / "fixtures" / "lakehouse"
A = REPO / "tests" / "fixtures" / "lakehouse-account"
ARN = "arn:aws:iam::111122223333:role/"


def _account(**extra: Any) -> str:
    doc = json.loads((A / "account-state.json").read_text())
    doc.update(extra)
    return json.dumps(doc)


def _translate(tc: Toolchain, account_text: str) -> LakehousePlan:
    return translate(
        tc, F / "schema.cedarschema", F / "policies.cedar", F / "entities.json",
        (F / "lakehouse.yaml").read_text(), account=load_account(account_text),
    )  # fmt: skip


# --------------------------------------------------------------------------- account state


def test_account_state_from_module_outputs() -> None:
    plan_maps = {
        "authztools_level_4": {
            "name": "authztools_level_4",
            "source_rules": ["X"],
            **json.loads((A / "attribute_mappings.json").read_text())["attribute_mappings"]["value"]["sales"][
                "authztools_level_4"
            ],
        }
    }
    doc = from_module(
        "sales",
        json.loads((A / "tenants.auto.tfvars.json").read_text()),
        json.loads((A / "attribute_mappings.json").read_text()),
        plan_maps,
        [f"{ARN}lakehouse-sales-abac-reconciler"],
    )
    assert doc == json.loads((A / "account-state.json").read_text())
    assert set(doc["attribute_mappings"]) == {"hand_made_public"}  # the generated one is deployed unchanged
    changed = dict(plan_maps)
    changed["authztools_level_4"] = {**plan_maps["authztools_level_4"], "regulations": ["pii"]}
    doc2 = from_module("sales", json.loads((A / "tenants.auto.tfvars.json").read_text()),
                       json.loads((A / "attribute_mappings.json").read_text()), changed)  # fmt: skip
    assert "authztools_level_4" in doc2["attribute_mappings"]  # deployed differently: proved as external
    with pytest.raises(LakehouseError, match="not in the module's tenants"):
        from_module("acme", json.loads((A / "tenants.auto.tfvars.json").read_text()))


def test_account_state_refusals() -> None:
    with pytest.raises(LakehouseError, match="unknown account state keys"):
        load_account(_account(personas={}))
    with pytest.raises(LakehouseError, match="principal_arn and sensitivity_values"):
        load_account(_account(readers={"x": {"principal_arn": f"{ARN}analyst"}}))
    with pytest.raises(LakehouseError, match="`tenant` is required"):
        load_account("readers: {}")


@pytest.mark.toolchain
def test_declared_grants_within_the_source_are_proved(toolchain: Toolchain) -> None:
    p = _translate(toolchain, _account())
    assert p.i6 is ProofStatus.PROVED, p.i6_failing
    assert "account.readers.everyone_public.analyst.read.table" in p.external
    assert "account.attribute_mappings.hand_made_public.Sales" in p.external
    assert p.to_json()["account_state"] == {"grants": 3, "refuted": []}
    assert (p.completeness or {})["lf_allows_source_denies"] == []


@pytest.mark.toolchain
def test_external_grants_without_zones_reach_every_zone(toolchain: Toolchain) -> None:
    """PR #18 review: the generated mappings' `zones: [consumption]` is not the account's zone
    scope; an external grant that omits zones is modelled with every zone of the tenant."""
    from authztools.translate.lakehouse.config import load_config  # noqa: PLC0415

    lh = load_config(
        (F / "lakehouse.yaml").read_text(), toolchain.cedar.translate_schema(F / "schema.cedarschema")
    )
    assert lh.zones == ("consumption",)
    grants = {g.name: dict(g.labels) for g in load_account(_account()).grants(lh)}
    assert "zone" not in grants["readers.everyone_public"]
    assert "zone" not in grants["attribute_mappings.hand_made_public.Sales"]
    raw = _account(readers={"raw_only": {"principal_arn": f"{ARN}analyst", "sensitivity_values": ["public"],
                                         "zones": ["raw"]}})  # fmt: skip
    assert dict(load_account(raw).grants(lh)[0].labels)["zone"] == ("raw",)  # explicit zones are kept


@pytest.mark.toolchain
def test_exceeding_external_grant_is_refuted(toolchain: Toolchain) -> None:
    wide = {
        "everyone_internal": {"principal_arn": f"{ARN}analyst", "sensitivity_values": ["public", "internal"]}
    }
    p = _translate(toolchain, _account(readers=wide))
    assert p.i6 is ProofStatus.REFUTED
    assert p.i6_counterexamples  # confirmed by the concrete evaluator
    assert (p.completeness or {})["lf_allows_source_denies"]  # and on the snapshot too


@pytest.mark.toolchain
def test_unknown_principal_and_describe_only(toolchain: Toolchain) -> None:
    p = _translate(
        toolchain,
        _account(
            readers={"stranger": {"principal_arn": f"{ARN}contractor", "sensitivity_values": ["public"]}},
            metadata_readers={"browser": {"principal_arn": f"{ARN}analyst_eu"}},
        ),
    )
    assert p.i6 is ProofStatus.REFUTED
    assert any("readers.stranger" in x and "grants it nothing" in x for x in p.i6_failing)
    meta = [ln for ln in p.external.splitlines() if "account.metadata_readers.browser" in ln]
    assert meta and all(".describe." in ln for ln in meta)  # DESCRIBE only


# --------------------------------------------------------------------------- drift


def _plan() -> dict[str, Any]:
    am = json.loads((A / "attribute_mappings.json").read_text())["attribute_mappings"]["value"]["sales"]
    return {
        "tenant": "sales",
        "method": "native_grant",
        "mappings": [{"name": "authztools_level_4", **am["authztools_level_4"]}],
    }


def test_drift_accepts_reconciler_and_declared_grants() -> None:
    perms = load_permissions(json.loads((A / "permissions.json").read_text()))
    r = drift(perms, _plan(), load_account(_account()))
    assert r.passed and r.items == []
    assert (r.owned, r.declared) == (2, 2)  # marked grants are owned, not foreign


def test_drift_kinds() -> None:
    perms = load_permissions(json.loads((A / "permissions.json").read_text()))
    tbl = perms[0]["Resource"]

    def grant(principal: str, perms: list[str], cond: str | None = None) -> dict[str, Any]:
        g: dict[str, Any] = {
            "Principal": {"DataLakePrincipalIdentifier": principal},
            "Resource": tbl,
            "Permissions": perms,
        }
        if cond:
            g["Condition"] = {"Expression": cond}
        return g

    junior = condition("sales", [("Level", ("Junior",))]).removesuffix(marker("sales"))
    extra = [
        grant(f"{ARN}intern", ["SELECT"], junior + marker("sales")),  # no mapping makes it eligible
        grant(f"{ARN}analyst", ["SELECT"], junior + marker("finance")),  # another tenant's reconciler
        grant("IAM_ALLOWED_PRINCIPALS", ["ALL"]),
        grant(f"{ARN}shadow", ["SELECT"]),  # hand-made, not in the account state
    ]
    r = drift(perms[:2] + extra, _plan(), load_account(_account()))  # the persona's grant is gone
    kinds = {(i.kind, i.fails_open) for i in r.items}
    assert kinds == {
        ("owned-unexpected", True),
        ("other-tenant-marker", True),
        ("iam-allowed-principals", True),
        ("foreign-grant", True),
        ("declared-missing", False),
    }
    assert not r.passed
    # without an account state, the persona's grant is foreign too, and the hand-made mapping's
    # marked grant is no mapping's the plan knows
    r2 = drift(perms, _plan(), None)
    assert [i.kind for i in r2.items].count("foreign-grant") == 2 and r2.owned == 1
    assert [i.kind for i in r2.items].count("owned-exceeds") == 1


def test_drift_owned_grants_go_to_iam_principals() -> None:
    """authztools-1tm: the released reconciler grants to `<account>:IAMPrincipals`; a marked grant
    to a role is not its own."""
    perms = load_permissions(json.loads((A / "permissions.json").read_text()))
    to_role = perms[0] | {"Principal": {"DataLakePrincipalIdentifier": f"{ARN}analyst"}}
    other_account = perms[0] | {"Principal": {"DataLakePrincipalIdentifier": "444455556666:IAMPrincipals"}}
    for g in (to_role, other_account):
        r = drift([g], _plan(), load_account(_account()))
        assert [i.kind for i in r.items if i.fails_open] == ["owned-unexpected"]


def test_drift_checks_what_a_grant_allows() -> None:
    """A marker and an eligible principal are not enough (PR #18 review): the permissions and the
    condition must be the reconciler's, and declared principals hold no more than declared."""
    perms = load_permissions(json.loads((A / "permissions.json").read_text()))
    owned, eu = perms[0], perms[1]
    acct = load_account(_account())
    wide = owned | {"Permissions": ["ALL"], "PermissionsWithGrantOption": ["ALL"]}
    bare = eu | {"Condition": {"Expression": marker("sales")}}  # no session-tag restriction
    no_elig = eu | {"Condition": {"Expression": eu["Condition"]["Expression"].split(" && ", 2)[2]}}
    other = owned | {"Condition": {"Expression": condition("sales", [("Level", ("Intern",))])}}
    extra = owned | {"Condition": {"Expression": condition("sales", [("Level", ("Junior",)), ("X", ("y",))])}}
    for g in (wide, bare, no_elig, other, extra):
        r = drift([g], _plan(), acct)
        assert [i.kind for i in r.items if i.fails_open] == ["owned-exceeds"], g

    def to(arn: str, g: dict[str, Any], **kw: Any) -> dict[str, Any]:
        unmarked = {k: v for k, v in g.items() if k != "Condition"}
        return unmarked | {"Principal": {"DataLakePrincipalIdentifier": arn}} | kw

    unmarked_eu = to(f"{ARN}analyst_eu", eu)  # analyst_eu: only a mapping's
    reader_all = to(f"{ARN}analyst", owned, Permissions=["ALL"])
    r = drift([unmarked_eu, reader_all], _plan(), acct)
    assert {i.kind for i in r.items if i.fails_open} == {"undeclared-grant", "declared-exceeds"}


def test_drift_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    plan = tmp_path / "lakehouse-plan.json"
    plan.write_text(json.dumps(_plan()))
    out = tmp_path / "drift.json"
    args = ["lakehouse", "drift", "--plan", str(tmp_path), "--permissions", str(A / "permissions.json")]
    assert main([*args, "--account-state", str(A / "account-state.json"), "--json", str(out)]) == 0
    assert "2 reconciler grants owned, 2 declared, 0 differences" in capsys.readouterr().out
    assert json.loads(out.read_text())["drift"] == []
    assert main(args) == EXIT_UNSOUND  # no account state: the persona and platform grants are foreign
    assert "FAIL-OPEN foreign-grant" in capsys.readouterr().out


@pytest.mark.toolchain
def test_report_proves_the_account_state(toolchain: Toolchain, tmp_path: Path) -> None:
    from authztools.report.run import generate  # noqa: PLC0415
    from authztools.report.run import load_config as load_report_config  # noqa: PLC0415

    cfg = tmp_path / "authztools.yaml"
    text = (F / "authztools.yaml").read_text()
    text = text.replace(
        "lakehouse: {kind: lakehouse-abac, config: lakehouse.yaml}",
        "lakehouse: {kind: lakehouse-abac, config: lakehouse.yaml, account_state: "
        f"{A / 'account-state.json'}}}",
    )
    for f in (
        "schema.cedarschema",
        "policies.cedar",
        "entities.json",
        "invariants.yaml",
        "lakehouse.yaml",
        "I_pii.cedar",
    ):
        (tmp_path / f).write_text((F / f).read_text())
    cfg.write_text(text)
    r = generate(toolchain, load_report_config(cfg), tmp_path / "out")
    assert next(p for p in r["properties"] if p["id"] == "I6.lakehouse")["result"] == "holds"
    acct = next(a for a in r["assumptions"] if a["id"] == "T-LH-ACCOUNT.lakehouse")
    assert "account state lists every grant" in acct["statement"] and acct.get("artifact")

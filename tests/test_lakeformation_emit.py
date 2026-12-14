"""Terraform and CloudFormation emitters for the Lake Formation plan (authztools-61t).

The structural tests read the emitted resources back and require exactly
the proved plan's tags, assignments, grants and filters. The `iac` tests
run `terraform validate` and `cfn-lint` (test tooling only; production
code never runs them).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from authztools.toolchain import ProofStatus, Toolchain
from authztools.translate.lakeformation.emit import (
    PATHS,
    Names,
    cloudformation,
    files,
    merged_grants,
    revoke_script,
    terraform,
)
from authztools.translate.lakeformation.translator import LakeFormationPlan, translate
from golden_cases import REPO

R = REPO / "tests" / "fixtures" / "reference"
GOLDEN = R / "lakeformation-emitted"
UPDATE = os.environ.get("AUTHZTOOLS_UPDATE_GOLDEN") == "1"

Grant = tuple[str, tuple[str, ...], tuple[tuple[str, tuple[str, ...]], ...]]
Filter = tuple[str, str, str, str, tuple[str, ...], str, str, tuple[str, ...]]
Assignment = tuple[str, str, str, tuple[tuple[str, str], ...]]  # database, table or "", column or ""


@pytest.fixture(scope="module")
def plan(toolchain: Toolchain) -> LakeFormationPlan:
    return translate(
        toolchain, R / "schema.cedarschema", R / "policies.cedar", R / "entities.json",
        (R / "lakeformation.yaml").read_text(),
    )  # fmt: skip


# --------------------------------------------------------------------------- expected (from the plan)


def _expected(plan: LakeFormationPlan) -> dict[str, Any]:
    cfg = plan.config
    return {
        "tags": {t.key: sorted(t.values) for t in cfg.tags},
        "assignments": sorted(
            (a.database, a.table or "", a.column or "", tuple(sorted(a.tags))) for a in plan.assignments
        ),
        "grants": sorted(  # one resource per principal and tag policy: SELECT and DESCRIBE merged
            (cfg.arn(p), tuple(sorted(perms)), tuple(sorted((k, tuple(sorted(v))) for k, v in expr)))
            for p, expr, perms in merged_grants(plan)
        ),
        "filters": sorted(
            (
                f.database,
                f.table_name,
                f.name,
                cfg.arn(f.principal),
                tuple(sorted(f.column_names)),
                f.sql(),
                cfg.catalog_id,
                tuple(sorted(f.permissions)),
            )
            for f in plan.filters
        ),
        "admins": sorted(cfg.admins),
    }


# --------------------------------------------------------------------------- read back


def _from_terraform(tf: dict[str, Any]) -> dict[str, Any]:
    r = tf["resource"]
    assigns: list[Assignment] = []
    for a in r["aws_lakeformation_resource_lf_tags"].values():
        tags = tuple(sorted((t["key"], t["value"]) for t in a["lf_tag"]))
        if "database" in a:
            assigns.append((a["database"][0]["name"], "", "", tags))
        elif "table" in a:
            assigns.append((a["table"][0]["database_name"], a["table"][0]["name"], "", tags))
        else:
            (c,) = a["table_with_columns"][0]["column_names"]
            assigns.append(
                (a["table_with_columns"][0]["database_name"], a["table_with_columns"][0]["name"], c, tags)
            )
    grants: list[Grant] = []
    dcf_grants: dict[str, tuple[str, tuple[str, ...]]] = {}
    for p in r["aws_lakeformation_permissions"].values():
        assert p["permissions_with_grant_option"] == []
        if "lf_tag_policy" in p:
            (pol,) = p["lf_tag_policy"]
            assert pol["resource_type"] == "TABLE"
            expr = tuple(sorted((e["key"], tuple(sorted(e["values"]))) for e in pol["expression"]))
            grants.append((p["principal"], tuple(sorted(p["permissions"])), expr))
        else:
            (ref,) = p["data_cells_filter"]
            dcf_grants[ref["name"]] = (p["principal"], tuple(sorted(p["permissions"])))
    filters: list[Filter] = []
    for f in r["aws_lakeformation_data_cells_filter"].values():
        (td,) = f["table_data"]
        principal, perms = dcf_grants[td["name"]]
        cols = tuple(sorted(td["column_names"]))
        sql = td["row_filter"][0]["filter_expression"]
        filters.append(
            (
                td["database_name"],
                td["table_name"],
                td["name"],
                principal,
                cols,
                sql,
                td["table_catalog_id"],
                perms,
            )
        )
    settings = r["aws_lakeformation_data_lake_settings"]["this"]
    assert "create_database_default_permissions" not in settings
    assert "create_table_default_permissions" not in settings
    assert settings["lifecycle"] == {"prevent_destroy": True}  # destroy removed every admin (authztools-cw1)
    return {
        "tags": {t["key"]: sorted(t["values"]) for t in r["aws_lakeformation_lf_tag"].values()},
        "assignments": sorted(assigns),
        "grants": sorted(grants),
        "filters": sorted(filters),
        "admins": sorted(settings["admins"]),
    }


def _from_cloudformation(t: dict[str, Any]) -> dict[str, Any]:
    by_type: dict[str, list[dict[str, Any]]] = {}
    for res in t["Resources"].values():
        by_type.setdefault(res["Type"].removeprefix("AWS::LakeFormation::"), []).append(res["Properties"])
    assigns: list[Assignment] = []
    for a in by_type["TagAssociation"]:
        tags: list[tuple[str, str]] = []
        for x in a["LFTags"]:
            (v,) = x["TagValues"]
            tags.append((x["TagKey"], v))
        res = a["Resource"]
        if "Database" in res:
            assigns.append((res["Database"]["Name"], "", "", tuple(sorted(tags))))
        elif "Table" in res:
            assigns.append((res["Table"]["DatabaseName"], res["Table"]["Name"], "", tuple(sorted(tags))))
        else:
            twc = res["TableWithColumns"]
            (c,) = twc["ColumnNames"]
            assigns.append((twc["DatabaseName"], twc["Name"], c, tuple(sorted(tags))))
    grants: list[Grant] = []
    dcf_grants: dict[str, tuple[str, tuple[str, ...]]] = {}
    for p in by_type["PrincipalPermissions"]:
        assert p["PermissionsWithGrantOption"] == []
        principal = p["Principal"]["DataLakePrincipalIdentifier"]
        if "LFTagPolicy" in p["Resource"]:
            pol = p["Resource"]["LFTagPolicy"]
            assert pol["ResourceType"] == "TABLE"
            expr = tuple(sorted((e["TagKey"], tuple(sorted(e["TagValues"]))) for e in pol["Expression"]))
            grants.append((principal, tuple(sorted(p["Permissions"])), expr))
        else:
            dcf_grants[p["Resource"]["DataCellsFilter"]["Name"]] = (
                principal,
                tuple(sorted(p["Permissions"])),
            )
    filters: list[Filter] = []
    for f in by_type["DataCellsFilter"]:
        principal, perms = dcf_grants[f["Name"]]
        cols = tuple(sorted(f["ColumnNames"]))
        sql = f["RowFilter"]["FilterExpression"]
        filters.append(
            (f["DatabaseName"], f["TableName"], f["Name"], principal, cols, sql, f["TableCatalogId"], perms)
        )
    (settings,) = by_type["DataLakeSettings"]
    # Measured (authztools-cw1): REPLACE cannot be created on a changed account; APPEND merges,
    # so the defaults are left to the revoke script; delete removed every admin, hence Retain.
    assert settings["MutationType"] == "APPEND"
    assert (
        "CreateDatabaseDefaultPermissions" not in settings and "CreateTableDefaultPermissions" not in settings
    )
    (res,) = [r for r in t["Resources"].values() if r["Type"] == "AWS::LakeFormation::DataLakeSettings"]
    assert res["DeletionPolicy"] == res["UpdateReplacePolicy"] == "Retain"
    return {
        "tags": {x["TagKey"]: sorted(x["TagValues"]) for x in by_type["Tag"]},
        "assignments": sorted(assigns),
        "grants": sorted(grants),
        "filters": sorted(filters),
        "admins": sorted(a["DataLakePrincipalIdentifier"] for a in settings["Admins"]),
    }


# --------------------------------------------------------------------------- offline


def test_names_are_unique_and_valid() -> None:
    tf, cfn = Names(camel=False), Names(camel=True)
    assert [tf("grant", "1", "a.b"), tf("grant", "1", "a-b"), tf("9x")] == [
        "grant_1_a_b",
        "grant_1_a_b_2",
        "r_9x",
    ]
    assert [cfn("Tags", "sales.orders"), cfn("tags", "sales_orders")] == [
        "TagsSalesOrders",
        "TagsSalesOrders2",
    ]


# --------------------------------------------------------------------------- structural round trip


@pytest.mark.toolchain
def test_terraform_round_trips_to_the_plan(plan: LakeFormationPlan) -> None:
    assert _from_terraform(terraform(plan)) == _expected(plan)


@pytest.mark.toolchain
def test_cloudformation_round_trips_to_the_plan(plan: LakeFormationPlan) -> None:
    assert _from_cloudformation(cloudformation(plan)) == _expected(plan)


STUB = r"""#!/bin/sh
echo "$*" >> "$LOG"
case "$1 $2" in
  "lakeformation get-data-lake-settings") echo '{"DataLakeSettings":{"DataLakeAdmins":[],"CreateDatabaseDefaultPermissions":[1],"CreateTableDefaultPermissions":[1]}}' ;;
  "glue get-database") echo '{"Database":{"Name":"d","CatalogId":"c","CreateTime":"t","Parameters":{"k":"v"},"CreateTableDefaultPermissions":[1]}}' ;;
  "glue update-database") for a in "$@"; do case "$a" in file://*) cat "${a#file://}" >> "$LOG.db";; esac; done ;;
  "glue get-tables") printf 'orders\tcustomers\n' ;;
  "lakeformation revoke-permissions") [ "$MODE" = ok ] && exit 0; echo "InvalidInputException" >&2; exit 254 ;;
  "lakeformation list-permissions") [ "$MODE" = absent ] && echo 0 || echo 1 ;;
esac
"""  # noqa: E501


@pytest.mark.toolchain
@pytest.mark.parametrize(("mode", "code"), [("ok", 0), ("absent", 0), ("stuck", 1)])
def test_revoke_script(plan: LakeFormationPlan, tmp_path: Path, mode: str, code: int) -> None:
    """Every database and each of its tables (listed at run time) is revoked; a failure counts
    unless the grant is confirmed absent; database defaults are cleared keeping other fields."""
    (tmp_path / "aws").write_text(STUB)
    (tmp_path / "aws").chmod(0o755)
    (tmp_path / "run.sh").write_text(revoke_script(plan))
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin", "LOG": str(tmp_path / "log"), "MODE": mode}
    r = subprocess.run(
        ["/bin/sh", str(tmp_path / "run.sh")], env=env, capture_output=True, text=True, check=False
    )
    assert r.returncode == code, r.stdout + r.stderr
    log = (tmp_path / "log").read_text()
    for db in ("finance", "hr", "sales"):
        assert f'"Database":{{"CatalogId":"111122223333","Name":"{db}"}}' in log
        assert f'"DatabaseName":"{db}","Name":"orders"' in log  # named tables, not a wildcard
    assert "TableWildcard" not in log and "DataLakePrincipalIdentifier=IAM_ALLOWED_PRINCIPALS" in log
    db_input, _ = json.JSONDecoder().raw_decode((tmp_path / "log.db").read_text())
    assert db_input == {"Name": "d", "Parameters": {"k": "v"}, "CreateTableDefaultPermissions": []}


@pytest.mark.toolchain
def test_refuted_plan_gets_no_deployable_output(plan: LakeFormationPlan, tmp_path: Path) -> None:
    """Review fix (PR #5): IaC only for a proved plan; stale files are removed."""
    plan.write(tmp_path)
    assert all((tmp_path / rel).is_file() for rel in PATHS)
    replace(plan, i6=ProofStatus.REFUTED).write(tmp_path)
    assert not any((tmp_path / rel).exists() for rel in PATHS) and not (tmp_path / "terraform").exists()
    assert (tmp_path / "lf-plan.json").is_file()  # the diagnostics stay
    replace(plan, i6=None).write(tmp_path)  # --no-proof
    assert not (tmp_path / PATHS[0]).exists()


@pytest.mark.toolchain
def test_dependencies_name_existing_resources(plan: LakeFormationPlan) -> None:
    tf = terraform(plan)
    defined = {f"{t}.{n}" for t, rs in tf["resource"].items() for n in rs}
    deps = {d for rs in tf["resource"].values() for body in rs.values() for d in body.get("depends_on", [])}
    assert deps and deps <= defined
    # review fix (PR #5): no tag-policy grant before every assignment, column overrides included
    assoc = {
        f"aws_lakeformation_resource_lf_tags.{n}"
        for n in tf["resource"]["aws_lakeformation_resource_lf_tags"]
    }
    for g in tf["resource"]["aws_lakeformation_permissions"].values():
        if "lf_tag_policy" in g:
            assert assoc <= set(g["depends_on"])
    grants = [g for g in tf["resource"]["aws_lakeformation_permissions"].values() if "lf_tag_policy" in g]
    keys = [(g["principal"], json.dumps(g["lf_tag_policy"], sort_keys=True)) for g in grants]
    assert len(keys) == len(set(keys))  # one resource per principal and LF-Tag policy
    cfn = cloudformation(plan)["Resources"]
    assert {d for r in cfn.values() for d in r.get("DependsOn", [])} <= set(cfn)


@pytest.mark.toolchain
@pytest.mark.parametrize(
    "rel",
    [
        "terraform/main.tf.json",
        "cloudformation/lakeformation.template.json",
        "revoke-iam-allowed-principals.sh",
    ],
)
def test_golden(plan: LakeFormationPlan, rel: str) -> None:
    text = dict(files(plan))[rel]
    path = GOLDEN / rel
    if UPDATE:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    assert path.read_text() == text, (
        "emitted output changed; rerun with AUTHZTOOLS_UPDATE_GOLDEN=1 and review"
    )


# --------------------------------------------------------------------------- IaC tools


def _need(tool: str) -> str:
    """The project-local pin (tools/install-iac, uv sync) first, then PATH."""
    local = REPO / ".tools" / "bin" / tool
    path = str(local) if local.is_file() else shutil.which(tool)
    if path is None:
        if os.environ.get("AUTHZTOOLS_REQUIRE_IAC") == "1":
            pytest.fail(f"{tool} required (AUTHZTOOLS_REQUIRE_IAC=1) but not on PATH")
        pytest.skip(f"{tool} not on PATH")
    return path


@pytest.mark.iac
@pytest.mark.toolchain
def test_cfn_lint(plan: LakeFormationPlan, tmp_path: Path) -> None:
    exe = _need("cfn-lint")
    f = tmp_path / "t.json"
    f.write_text(json.dumps(cloudformation(plan)))
    r = subprocess.run([exe, str(f)], capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.iac
@pytest.mark.toolchain
def test_terraform_validate(plan: LakeFormationPlan, tmp_path: Path) -> None:
    exe = _need("terraform")
    (tmp_path / "main.tf.json").write_text(json.dumps(terraform(plan)))
    init = subprocess.run(
        [exe, f"-chdir={tmp_path}", "init", "-backend=false", "-input=false", "-no-color"],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    if init.returncode != 0:
        if os.environ.get("AUTHZTOOLS_REQUIRE_IAC") == "1":
            pytest.fail(f"terraform init failed: {init.stdout}{init.stderr}")
        pytest.skip("terraform init failed (no network or provider cache)")
    r = subprocess.run(
        [exe, f"-chdir={tmp_path}", "validate", "-no-color"], capture_output=True, text=True, check=False
    )
    assert r.returncode == 0, r.stdout + r.stderr

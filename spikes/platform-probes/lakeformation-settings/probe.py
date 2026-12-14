#!/usr/bin/env python3
"""Probe: what the emitted Lake Formation data-lake-settings resources do to
a live account (authztools-cw1).

Questions:
  1. CloudFormation `AWS::LakeFormation::DataLakeSettings` as emitted
     (`MutationType: REPLACE`, empty `CreateDatabase/TableDefaultPermissions`):
     does CREATE succeed on an account whose settings are not at defaults,
     and does it clear the IAMAllowedPrincipals defaults? What does DELETE do?
  2. The same with `MutationType: APPEND`.
  3. Terraform `aws_lakeformation_data_lake_settings` as emitted (no
     `create_*_default_permissions` blocks): does apply clear the defaults?
     What does destroy do?

Safety: the account's settings are saved first (baseline.json) and restored
after every scenario and in a `finally`. The templates list the account's
existing admins, so a successful deploy never removes an admin; only
DELETE/destroy can, until the immediate restore.

    AWS_PROFILE=dev-blue uv run --with boto3 python3 probe.py
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import boto3

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
REGION = "us-east-1"
STACK = "authztools-cw1-lf-settings-probe"
sys.path.insert(0, str(REPO / "src"))

session = boto3.Session(region_name=REGION)
lf = session.client("lakeformation")
cfn = session.client("cloudformation")


def redact(text: str, account: str) -> str:
    """The repository is public: no account id, SSO role suffix or SageMaker domain id."""
    text = text.replace(account, "<account>")
    text = re.sub(r"(AWSReservedSSO_[A-Za-z]+)_[0-9a-f]{16}", r"\1_<sso>", text)
    return re.sub(r"dzd_[a-z0-9]+", "dzd_<domain>", text)


def settings() -> dict[str, Any]:
    return lf.get_data_lake_settings()["DataLakeSettings"]


def summary(s: dict[str, Any]) -> dict[str, Any]:
    return {
        "admins": sorted(a["DataLakePrincipalIdentifier"] for a in s.get("DataLakeAdmins", [])),
        "create_database_default": s.get("CreateDatabaseDefaultPermissions", []),
        "create_table_default": s.get("CreateTableDefaultPermissions", []),
    }


def restore(baseline: dict[str, Any]) -> dict[str, Any]:
    lf.put_data_lake_settings(DataLakeSettings=baseline)
    got = settings()
    assert summary(got) == summary(baseline), f"restore mismatch: {summary(got)}"
    return summary(got)


def emitted() -> tuple[dict[str, Any], dict[str, Any]]:
    """The settings resources exactly as the emitters produce them for the reference plan."""
    from authztools.toolchain import Toolchain  # noqa: PLC0415
    from authztools.translate.lakeformation.emit import cloudformation, terraform  # noqa: PLC0415
    from authztools.translate.lakeformation.translator import translate  # noqa: PLC0415

    ref = REPO / "tests" / "fixtures" / "reference"
    plan = translate(
        Toolchain.discover(search_from=REPO), ref / "schema.cedarschema", ref / "policies.cedar",
        ref / "entities.json", (ref / "lakeformation.yaml").read_text(), prove=False,
    )
    c = cloudformation(plan)["Resources"]["DataLakeSettings"]
    t = terraform(plan)["resource"]["aws_lakeformation_data_lake_settings"]["this"]
    return c, t


def wait_stack(final: set[str]) -> str:
    while True:
        try:
            st = cfn.describe_stacks(StackName=STACK)["Stacks"][0]["StackStatus"]
        except cfn.exceptions.ClientError as e:
            if "does not exist" in str(e):
                return "DELETED"
            raise
        if st in final or st.endswith("_FAILED") or st.endswith("ROLLBACK_COMPLETE"):
            return st
        time.sleep(5)


def stack_reason() -> str:
    evs = cfn.describe_stack_events(StackName=STACK)["StackEvents"]
    return next((e.get("ResourceStatusReason", "") for e in evs if e["ResourceStatus"].endswith("FAILED")), "")


def cfn_scenario(resource: dict[str, Any], mutation: str, admins: list[str]) -> dict[str, Any]:
    r = json.loads(json.dumps(resource))
    r["Properties"]["MutationType"] = mutation
    r["Properties"]["Admins"] = [{"DataLakePrincipalIdentifier": a} for a in admins]
    body = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"DataLakeSettings": r}}
    out: dict[str, Any] = {"mutation_type": mutation}
    cfn.create_stack(StackName=STACK, TemplateBody=json.dumps(body))
    out["create_status"] = wait_stack({"CREATE_COMPLETE"})
    if out["create_status"] != "CREATE_COMPLETE":
        out["create_failure"] = stack_reason()
    out["after_create"] = summary(settings())
    cfn.delete_stack(StackName=STACK)
    out["delete_status"] = wait_stack({"DELETE_COMPLETE"})
    out["after_delete"] = summary(settings())
    return out


def tf_scenario(resource: dict[str, Any], admins: list[str]) -> dict[str, Any]:
    tf = shutil.which("terraform") or str(REPO / ".tools" / "bin" / "terraform")
    r = dict(resource)
    r["admins"] = admins
    r.pop("catalog_id", None)  # the reference plan's catalog id is not this account
    cfg = {
        "terraform": {"required_providers": {"aws": {"source": "hashicorp/aws", "version": ">= 6.0"}}},
        "provider": {"aws": {"region": REGION}},
        "resource": {"aws_lakeformation_data_lake_settings": {"this": r}},
    }
    out: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="authztools-cw1-tf-") as d:
        (Path(d) / "main.tf.json").write_text(json.dumps(cfg, indent=1))
        run = lambda *a: subprocess.run([tf, f"-chdir={d}", *a], capture_output=True, text=True, check=False)  # noqa: E731, S603
        init = run("init", "-input=false", "-no-color")
        if init.returncode != 0:
            return {"error": init.stderr[-2000:]}
        apply = run("apply", "-auto-approve", "-input=false", "-no-color")
        out["apply_ok"] = apply.returncode == 0
        if apply.returncode != 0:
            out["apply_error"] = apply.stderr[-2000:]
        out["after_apply"] = summary(settings())
        destroy = run("destroy", "-auto-approve", "-input=false", "-no-color")
        out["destroy_ok"] = destroy.returncode == 0
        if destroy.returncode != 0:
            out["destroy_error"] = destroy.stderr[-2000:]
        out["after_destroy"] = summary(settings())
    return out


def main() -> int:
    ident = session.client("sts").get_caller_identity()
    baseline = settings()
    acct = ident["Account"]
    (HERE / "baseline.json").write_text(
        redact(json.dumps({"account": acct, "region": REGION, "DataLakeSettings": baseline}, indent=1), acct) + "\n"
    )
    admins = sorted(a["DataLakePrincipalIdentifier"] for a in baseline["DataLakeAdmins"])
    c, t = emitted()
    results: dict[str, Any] = {"account": ident["Account"], "region": REGION, "date": time.strftime("%Y-%m-%d"),
                               "baseline": summary(baseline), "emitted": {"cloudformation": c, "terraform": t}}
    try:
        for mutation in ("REPLACE", "APPEND"):
            results[f"cfn_{mutation.lower()}"] = cfn_scenario(c, mutation, admins)
            results[f"cfn_{mutation.lower()}"]["restored"] = restore(baseline)
        results["terraform"] = tf_scenario(t, admins)
        results["terraform"]["restored"] = restore(baseline)
    finally:
        try:
            cfn.delete_stack(StackName=STACK)
            wait_stack({"DELETE_COMPLETE"})
        finally:
            results["final"] = restore(baseline)
            (HERE / "results.json").write_text(redact(json.dumps(results, indent=1), acct) + "\n")
    print(redact(json.dumps({k: v for k, v in results.items() if k != "emitted"}, indent=1), acct))
    return 0


if __name__ == "__main__":
    sys.exit(main())

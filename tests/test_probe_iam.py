"""The sample IAM for the AgentCore probe stays in step with the probe and the workflow."""

from __future__ import annotations

import json
import re
from typing import Any

import yaml

from golden_cases import REPO

IAM = REPO / "tools" / "probes" / "iam"
PROBE = (REPO / "tools" / "probes" / "agentcore_numbers.py").read_text()
WORKFLOW = yaml.safe_load((REPO / ".github" / "workflows" / "agentcore-probe.yml").read_text())

# boto3 client method used by the probe -> IAM action it needs.
ACTIONS = {
    ("iam", "create_role"): "iam:CreateRole",
    ("iam", "attach_role_policy"): "iam:AttachRolePolicy",
    ("iam", "put_role_policy"): "iam:PutRolePolicy",
    ("iam", "list_role_policies"): "iam:ListRolePolicies",
    ("iam", "delete_role_policy"): "iam:DeleteRolePolicy",
    ("iam", "list_attached_role_policies"): "iam:ListAttachedRolePolicies",
    ("iam", "detach_role_policy"): "iam:DetachRolePolicy",
    ("iam", "delete_role"): "iam:DeleteRole",
    ("lam", "create_function"): "lambda:CreateFunction",
    ("lam", "delete_function"): "lambda:DeleteFunction",
    ("ac", "create_policy_engine"): "bedrock-agentcore:CreatePolicyEngine",
    ("ac", "get_policy_engine"): "bedrock-agentcore:GetPolicyEngine",
    ("ac", "delete_policy_engine"): "bedrock-agentcore:DeletePolicyEngine",
    ("ac", "create_gateway"): "bedrock-agentcore:CreateGateway",
    ("ac", "get_gateway"): "bedrock-agentcore:GetGateway",
    ("ac", "delete_gateway"): "bedrock-agentcore:DeleteGateway",
    ("ac", "create_gateway_target"): "bedrock-agentcore:CreateGatewayTarget",
    ("ac", "get_gateway_target"): "bedrock-agentcore:GetGatewayTarget",
    ("ac", "delete_gateway_target"): "bedrock-agentcore:DeleteGatewayTarget",
    ("ac", "create_policy"): "bedrock-agentcore:CreatePolicy",
    ("ac", "get_policy"): "bedrock-agentcore:GetPolicy",
    ("ac", "delete_policy"): "bedrock-agentcore:DeletePolicy",
}
# Implied by the calls above (tags on create, role passing, the signed MCP calls, log cleanup).
IMPLIED = {
    "iam:TagRole", "iam:PassRole", "lambda:TagResource", "bedrock-agentcore:TagResource",
    "bedrock-agentcore:InvokeGateway", "logs:DeleteLogGroup",
}  # fmt: skip


def _doc(name: str) -> dict[str, Any]:
    return json.loads((IAM / f"{name}.json").read_text())


def _allowed(doc: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for s in doc["Statement"]:
        if s["Effect"] == "Allow":
            a = s["Action"]
            out |= {a} if isinstance(a, str) else set(a)
    return out


def test_only_the_account_placeholder() -> None:
    for f in IAM.glob("*.json"):
        text = f.read_text()
        assert "ACCOUNT_ID" in text or f.name == "trust-policy.json"
        assert not re.search(r"\b\d{12}\b", text), f"{f.name} contains a real account id"


def test_trust_matches_the_workflow_environment() -> None:
    # The job picks development-pr for pull requests and development otherwise.
    expr = WORKFLOW["jobs"]["probe"]["environment"]
    envs = set(re.findall(r"'([\w-]+)'", expr)) - {"pull_request"}
    assert envs == {"development", "development-pr"}
    cond = _doc("trust-policy")["Statement"][0]["Condition"]["StringEquals"]
    subs = cond["token.actions.githubusercontent.com:sub"]
    assert sorted(subs) == sorted(f"repo:kbrockhoff/authorization-aidlc-tools:environment:{e}" for e in envs)
    assert cond["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com"


def test_every_probe_call_is_permitted() -> None:
    called = set(re.findall(r"\b(iam|lam|ac)\.(\w+)\(", PROBE))
    unknown = called - set(ACTIONS)
    assert not unknown, f"map these probe calls to IAM actions: {sorted(unknown)}"
    needed = {ACTIONS[c] for c in called} | IMPLIED
    missing = needed - _allowed(_doc("permissions-policy"))
    assert not missing, f"permissions-policy.json lacks {sorted(missing)}"


def test_boundary_is_required_and_matches_the_workflow() -> None:
    name = WORKFLOW["jobs"]["probe"]["env"]["PROBE_PERMISSIONS_BOUNDARY"]
    stmt = next(s for s in _doc("permissions-policy")["Statement"] if "iam:CreateRole" in s["Action"])
    assert stmt["Condition"]["StringEquals"]["iam:PermissionsBoundary"].endswith(f":policy/{name}")
    assert "PermissionsBoundary" in PROBE


def test_names_and_tags_match_the_scoping() -> None:
    assert 'PREFIX = f"azt-probe-{RUN_ID}"' in PROBE
    create = next(
        s for s in _doc("permissions-policy")["Statement"] if s["Sid"].startswith("CreateOnlyEphemeral")
    )
    required = {k.split("/", 1)[1]: v for k, v in create["Condition"]["StringEquals"].items()}
    tags = re.search(r"TAGS = (\{[^}]*\})", PROBE)
    assert tags is not None
    probe_tags = eval(tags.group(1))  # noqa: S307 - a literal dict from our own source
    assert all(probe_tags.get(k) == v for k, v in required.items())

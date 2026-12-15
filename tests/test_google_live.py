"""Google Agent Gateway preflight and drift against recorded API shapes
(authztools-1bp.13, authztools-1bp.15).

`FakeGoogle` answers like the documented APIs (IAM v3 accessPolicies and
policyBindings:searchTargetPolicyBindings, Org Policy v2 getEffectivePolicy,
Resource Manager getIamPolicy). The deployed state starts as exactly what the
plan says; each test changes one thing.
"""

from __future__ import annotations

import copy
import json
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from authztools.cli import EXIT_REFUSED, EXIT_UNSOUND, main
from authztools.toolchain import Toolchain
from authztools.translate.google import live
from authztools.translate.google.live import GoogleApiError, GoogleClient, drift, may_grant_egress, preflight
from authztools.translate.google.translator import PERMISSION, GooglePlan, load_config, translate
from golden_cases import REPO

R = REPO / "tests" / "fixtures" / "reference"
PROJECT = "projects/123"
GATEWAY = "//networkservices.googleapis.com/projects/123/locations/us-central1/agentGateways/egress-gw"
PROJECT_TARGET = "//cloudresourcemanager.googleapis.com/projects/123"
OURS = "projects/123/locations/global/accessPolicies/authztools-crm"
SEARCH = "locations/global/policyBindings:searchTargetPolicyBindings"


class FakeGoogle:
    def __init__(self, policies: list[dict[str, Any]], bindings: dict[str, list[str]]) -> None:
        self.policies = policies
        self.bindings = bindings  # target -> policy names
        self.enforced: bool | None = False
        self.constraints = {"iam.managed.disableAccessPolicyBinding"}  # the reference's (singular) name
        self.unknown_status = 400
        self.iam: list[dict[str, Any]] = [{"role": "roles/viewer", "members": ["user:a@example.com"]}]
        self.page_size = 1000
        self.calls: list[str] = []

    def __call__(self, method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        self.calls.append(f"{method} {url}")
        u = urllib.parse.urlparse(url)
        q = dict(urllib.parse.parse_qsl(u.query))
        if (
            method == "GET"
            and u.netloc == "iam.googleapis.com"
            and u.path == f"/v3/{PROJECT}/locations/global/accessPolicies"
        ):
            start = int(q.get("pageToken") or 0)
            page = self.policies[start : start + self.page_size]
            nxt = start + self.page_size
            return {
                "accessPolicies": page,
                **({"nextPageToken": str(nxt)} if nxt < len(self.policies) else {}),
            }
        if method == "GET" and u.netloc == "iam.googleapis.com" and u.path == f"/v3/{PROJECT}/{SEARCH}":
            assert q["filter"] == "policyKind=ACCESS"
            names = self.bindings.get(q["target"], [])
            return {
                "policyBindings": [
                    {"name": f"{PROJECT}/locations/global/policyBindings/b{i}",
                     "target": {"resource": q["target"]}, "policyKind": "ACCESS", "policy": n}
                    for i, n in enumerate(names)
                ]
            }  # fmt: skip
        if method == "GET" and u.netloc == "orgpolicy.googleapis.com":
            prefix, suffix = f"/v2/{PROJECT}/policies/", ":getEffectivePolicy"
            assert u.path.startswith(prefix) and u.path.endswith(suffix)
            name = u.path.removeprefix(prefix).removesuffix(suffix)
            if name not in self.constraints:
                raise GoogleApiError(f"GET {url}: HTTP {self.unknown_status}", self.unknown_status)
            if self.enforced is None:
                return {"name": f"projects/123/policies/{name}"}
            return {"name": f"projects/123/policies/{name}", "spec": {"rules": [{"enforce": self.enforced}]}}
        if method == "POST" and u.netloc == "cloudresourcemanager.googleapis.com":
            assert u.path == f"/v1/{PROJECT}:getIamPolicy" and body == {
                "options": {"requestedPolicyVersion": 3}
            }
            return {"version": 3, "etag": "BwX=", "bindings": self.iam}
        raise AssertionError(f"unexpected call {method} {url}")


@pytest.fixture(scope="module")
def plan(toolchain: Toolchain) -> GooglePlan:
    return translate(
        toolchain, R / "schema.cedarschema", R / "policies.cedar", R / "entities.json",
        (R / "google.yaml").read_text(), check=False,
    )  # fmt: skip


def deployed(plan: GooglePlan) -> dict[str, Any]:
    """The access policy exactly as the plan says (as the API returns it: no source_rules)."""
    rules = [{k: v for k, v in r.items() if k != "source_rules"} for r in plan.to_json()["policy"]["rules"]]
    return {
        "name": OURS,
        "uid": "u-1",
        "etag": "e1",
        "displayName": "authztools crm",
        "details": {"rules": rules},
    }


def fake(plan: GooglePlan) -> FakeGoogle:
    return FakeGoogle([deployed(plan)], {GATEWAY: [OURS]})


def kinds(g: FakeGoogle, plan: GooglePlan) -> list[tuple[str, bool]]:
    return sorted((i.kind, i.fails_open) for i in drift(GoogleClient(g), plan).items)


# --------------------------------------------------------------------------- preflight


def test_preflight_passes_and_refuses() -> None:
    cfg = load_config((R / "google.yaml").read_text())
    g = FakeGoogle([], {GATEWAY: [OURS]})
    assert preflight(GoogleClient(g), cfg) == []
    g.enforced = True
    assert [f.code for f in preflight(GoogleClient(g), cfg)] == ["GOOGLE-BINDINGS-DISABLED"]
    g.enforced = False
    g.bindings[GATEWAY] = [f"{PROJECT}/locations/global/accessPolicies/other{i}" for i in range(5)]
    assert [f.code for f in preflight(GoogleClient(g), cfg)] == ["GOOGLE-BINDING-LIMIT"]
    g.bindings[GATEWAY] = [*g.bindings[GATEWAY][:4], OURS]  # our own binding does not count
    assert preflight(GoogleClient(g), cfg) == []


def test_preflight_constraint_name_fallback() -> None:
    """The singular name is the reference's; an API that only knows the plural is still asked."""
    cfg = load_config((R / "google.yaml").read_text())
    g = FakeGoogle([], {})
    g.constraints = {"iam.managed.disableAccessPolicyBindings"}
    g.enforced = True
    (f,) = preflight(GoogleClient(g), cfg)
    assert f.code == "GOOGLE-BINDINGS-DISABLED" and "disableAccessPolicyBindings" in f.message
    assert sum("orgpolicy" in c for c in g.calls) == 2
    g.unknown_status = 403  # not "unknown constraint": no fallback, fail closed
    with pytest.raises(GoogleApiError, match="HTTP 403"):
        preflight(GoogleClient(g), cfg)


def test_preflight_fails_closed_on_unrecognised_answers() -> None:
    cfg = load_config((R / "google.yaml").read_text())
    g = FakeGoogle([], {})
    g.enforced = None  # an effective policy without rules
    with pytest.raises(GoogleApiError, match="has no rules"):
        preflight(GoogleClient(g), cfg)
    bad = load_config(
        (R / "google.yaml").read_text().replace("parent: projects/123", "parent: projects/my-proj")
    )
    with pytest.raises(GoogleApiError, match="project number"):
        preflight(GoogleClient(FakeGoogle([], {})), bad)


# --------------------------------------------------------------------------- drift


@pytest.mark.toolchain
def test_no_drift_when_deployed_matches(plan: GooglePlan) -> None:
    g = fake(plan)
    r = drift(GoogleClient(g), plan)
    assert r.items == [] and r.passed
    assert any("authztools-1bp.24" in n for n in r.not_checked)  # the dry-run mode is not claimed as checked


@pytest.mark.toolchain
def test_rule_changes(plan: GooglePlan) -> None:
    g = fake(plan)
    rules = g.policies[0]["details"]["rules"]
    allow = next(r for r in rules if r["effect"] == "ALLOW")
    deny = next(r for r in rules if r["effect"] == "DENY")
    widened = copy.deepcopy(allow)
    widened["principals"] = ["principalSet://agents.global.org-123456789012.system.id.goog/*"]
    widened["conditions"] = {"iap.googleapis.com": {"expression": "true"}}
    rules.remove(deny)
    rules.append(widened)
    assert kinds(g, plan) == [("excess-allow-rule", True), ("missing-deny-rule", True)]
    g = fake(plan)
    rules = g.policies[0]["details"]["rules"]
    rules.remove(next(r for r in rules if r["effect"] == "ALLOW"))
    for r in rules:
        r["description"] = "edited by hand"  # cosmetic: not drift
    assert kinds(g, plan) == [("missing-allow-rule", False)]


@pytest.mark.toolchain
def test_missing_policy_or_binding_fails_open(plan: GooglePlan) -> None:
    g = fake(plan)
    g.policies = []
    g.bindings = {}
    assert kinds(g, plan) == [("missing-binding", True), ("missing-policy", True)]
    g = fake(plan)
    g.bindings = {PROJECT_TARGET: [OURS]}  # bound to the project, not to the configured gateway
    assert kinds(g, plan) == [("missing-binding", True), ("unexpected-binding", True)]
    g.bindings = {GATEWAY: [OURS], PROJECT_TARGET: [OURS]}  # also at every gateway of the project
    assert kinds(g, plan) == [("unexpected-binding", True)]


@pytest.mark.toolchain
def test_foreign_policies_and_classic_grants(plan: GooglePlan) -> None:
    g = fake(plan)
    other = f"{PROJECT}/locations/global/accessPolicies/team-x"
    g.policies.append({
        "name": other,
        "details": {"rules": [
            {"effect": "ALLOW", "principals": ["principalSet://x/*"],
             "operation": {"permissions": ["iap.googleapis.com/*.*"]}},
            {"effect": "DENY", "principals": ["principal://y"], "operation": {"permissions": [PERMISSION]}},
            {"effect": "ALLOW", "principals": ["principal://z"],
             "operation": {"permissions": ["eventarc.googleapis.com/messageBuses.publish"]}},
        ]},
    })  # fmt: skip
    g.bindings[PROJECT_TARGET] = [other, f"{PROJECT}/locations/global/accessPolicies/unreadable"]
    g.iam.append(
        {"role": "roles/iap.egressor", "members": ["serviceAccount:agent@p.iam.gserviceaccount.com"]}
    )
    assert kinds(g, plan) == [
        ("classic-egressor-grant", True),
        ("foreign-allow", True),
        ("foreign-deny", False),
        ("foreign-policy-unreadable", True),
    ]


@pytest.mark.parametrize(
    ("op", "grants"),
    [
        ({"permissions": [PERMISSION]}, True),
        ({"permissions": ["iap.googleapis.com/*.*"]}, True),
        ({"permissions": ["role:roles/iap.egressor"]}, True),  # roles are not expanded: conservative
        ({"permissions": ["iap.googleapis.com/*.*"], "excludedPermissions": [PERMISSION]}, False),
        ({"permissions": ["aiplatform.googleapis.com/*.*"]}, False),
    ],
)
def test_may_grant_egress(op: dict[str, Any], grants: bool) -> None:
    assert may_grant_egress({"effect": "ALLOW", "operation": op}) is grants


@pytest.mark.toolchain
def test_pagination(plan: GooglePlan) -> None:
    g = fake(plan)
    g.policies = [{"name": f"{PROJECT}/locations/global/accessPolicies/p{i}", "details": {"rules": []}}
                  for i in range(3)] + g.policies  # fmt: skip
    g.page_size = 2
    assert kinds(g, plan) == []
    assert sum("accessPolicies" in c and "searchTarget" not in c for c in g.calls) == 2


# --------------------------------------------------------------------------- CLI


@pytest.mark.toolchain
def test_cli_exit_codes(plan: GooglePlan, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    g = fake(plan)

    def transport(token: str) -> FakeGoogle:
        del token
        return g

    monkeypatch.setattr(live, "http_transport", transport)
    monkeypatch.setenv("GOOGLE_OAUTH_ACCESS_TOKEN", "t")
    src = ["--schema", str(R / "schema.cedarschema"), "--policies", str(R / "policies.cedar"),
           "--entities", str(R / "entities.json"), "--config", str(R / "google.yaml")]  # fmt: skip
    assert main(["google", "preflight", "--config", str(R / "google.yaml")]) == 0
    out = tmp_path / "d.json"
    assert main(["google", "drift", *src, "--json", str(out)]) == 0
    assert json.loads(out.read_text())["drift"] == []
    g.iam.append({"role": "roles/iap.egressor", "members": ["user:b@example.com"]})
    assert main(["google", "drift", *src]) == EXIT_UNSOUND
    g.enforced = True
    assert main(["google", "preflight", "--config", str(R / "google.yaml")]) == EXIT_REFUSED
    monkeypatch.delenv("GOOGLE_OAUTH_ACCESS_TOKEN")
    assert main(["google", "drift", *src]) == EXIT_REFUSED


def test_preflight_refuses_conditional_effective_policies() -> None:
    """Review round 2: a conditional enforce rule next to an unconditional non-enforcing one cannot be
    resolved here (CEL over resource tags), so preflight refuses instead of picking the fallback."""
    cfg = load_config((R / "google.yaml").read_text())
    g = FakeGoogle([], {})
    real = g.__call__

    def conditional(method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        if "orgpolicy" in url:
            return {"name": "x", "spec": {"rules": [
                {"enforce": True, "condition": {"expression": "resource.matchTag('env', 'prod')"}},
                {"enforce": False},
            ]}}  # fmt: skip
        return real(method, url, body)

    with pytest.raises(GoogleApiError, match="conditional rules"):
        preflight(GoogleClient(conditional), cfg)

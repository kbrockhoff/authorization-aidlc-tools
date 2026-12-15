"""Read-only checks against Google Cloud for the Agent Gateway target
(authztools-1bp.13 preflight, authztools-1bp.15 drift).

API shapes are taken from the IAM v3 discovery document
(https://iam.googleapis.com/$discovery/rest?version=v3), the Org Policy v2
reference (projects.policies.getEffectivePolicy) and the Resource Manager
getIamPolicy reference:

- access policies: `GET v3/{parent}/locations/global/accessPolicies` ->
  `accessPolicies[]` with `name`, `details.rules[]` (`effect`, `principals`,
  `excludedPrincipals`, `operation.{permissions,excludedPermissions}`,
  `conditions` {service: {expression}});
- bindings: `GET v3/{parent}/locations/global/policyBindings:searchTargetPolicyBindings?target=T`
  -> `policyBindings[]` with `target.resource`, `policyKind`, `policy`;
- org policy: `GET orgpolicy v2/{project}/policies/{constraint}:getEffectivePolicy`
  -> `spec.rules[].enforce`;
- classic allow policy: `POST cloudresourcemanager v1/{project}:getIamPolicy`
  -> `bindings[]` with `role`, `members`.

Not checked, because no documented API was found: whether a policy is in
dry run (authztools-1bp.24) and Agent Registry contents (authztools-1bp.25).
`roles/iap.egressor` granted on individual registry resources is not read;
only the project's allow policy is.

Every HTTP call goes through a `Transport`, so tests replay recorded
responses. The access token comes from the caller (google-github-actions/auth
`token_format: access_token`); no external program is run.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, Protocol, cast

from authztools.translate.google.translator import PERMISSION, Config, GooglePlan

IAM = "https://iam.googleapis.com/v3"
ORGPOLICY = "https://orgpolicy.googleapis.com/v2"
CRM = "https://cloudresourcemanager.googleapis.com/v1"
# The org policy constraints reference lists the singular name; the Agent Platform setup
# pages write the plural. The singular is tried first, the plural only if the API does not
# know the singular (400/404).
BINDINGS_CONSTRAINT = "iam.managed.disableAccessPolicyBinding"
BINDINGS_CONSTRAINT_ALT = "iam.managed.disableAccessPolicyBindings"
EGRESSOR = "roles/iap.egressor"
MAX_ACCESS_POLICIES_PER_RESOURCE = 5  # IAM quotas: at most 5 UAPs bound to one resource
HTTP_TIMEOUT = 30.0


class GoogleApiError(RuntimeError):
    """A Google API call failed or answered something unrecognised (never a pass)."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class Transport(Protocol):
    def __call__(self, method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]: ...


def http_transport(token: str) -> Transport:
    def call(method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(  # noqa: S310 - fixed https Google API hosts
            url, data=data, method=method,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )  # fmt: skip
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:  # noqa: S310
                raw = r.read()
        except urllib.error.HTTPError as e:
            raise GoogleApiError(f"{method} {url}: HTTP {e.code}: {e.read()[:300]!r}", e.code) from e
        except (urllib.error.URLError, OSError) as e:
            raise GoogleApiError(f"{method} {url}: {e}") from e
        try:
            d: Any = json.loads(raw or b"{}")
        except json.JSONDecodeError as e:
            raise GoogleApiError(f"{method} {url}: not JSON: {e}") from e
        if not isinstance(d, dict):
            raise GoogleApiError(f"{method} {url}: JSON is not an object")
        return cast("dict[str, Any]", d)

    return call


def token_from_env(name: str) -> str:
    tok = os.environ.get(name, "")
    if not tok:
        raise GoogleApiError(
            f"no access token in ${name} (google-github-actions/auth, token_format: access_token)"
        )
    return tok


def _list(v: object) -> list[dict[str, Any]]:
    items = cast("list[object]", v) if isinstance(v, list) else []
    return [cast("dict[str, Any]", x) for x in items if isinstance(x, dict)]


def _strs(v: object) -> list[str]:
    return [str(x) for x in cast("list[object]", v)] if isinstance(v, list) else []


@dataclass
class GoogleClient:
    transport: Transport

    def _pages(self, url: str, key: str) -> Iterator[dict[str, Any]]:
        token = ""
        while True:
            sep = "&" if "?" in url else "?"
            page = self.transport(
                "GET", url + (f"{sep}pageToken={urllib.parse.quote(token)}" if token else "")
            )
            yield from _list(page.get(key))
            token = str(page.get("nextPageToken") or "")
            if not token:
                return

    def access_policies(self, parent: str) -> list[dict[str, Any]]:
        return list(
            self._pages(f"{IAM}/{parent}/locations/global/accessPolicies?pageSize=1000", "accessPolicies")
        )

    def access_bindings(self, parent: str, target: str) -> list[dict[str, Any]]:
        q = urllib.parse.urlencode({"target": target, "filter": "policyKind=ACCESS", "pageSize": 1000})
        url = f"{IAM}/{parent}/locations/global/policyBindings:searchTargetPolicyBindings?{q}"
        return list(self._pages(url, "policyBindings"))

    def constraint_enforced(self, project: str, constraint: str) -> bool:
        d = self.transport("GET", f"{ORGPOLICY}/{project}/policies/{constraint}:getEffectivePolicy")
        rules = _list(cast("dict[str, Any]", d.get("spec") or {}).get("rules"))
        if not rules:
            raise GoogleApiError(f"effective policy for {constraint} has no rules: {json.dumps(d)[:200]}")
        if any("condition" in r for r in rules):
            # conditions are CEL over resource tags this tool cannot evaluate: refuse, never guess
            raise GoogleApiError(
                f"the effective policy for {constraint} on {project} has conditional rules; "
                "decide by hand whether access policy bindings are allowed"
            )
        return any(r.get("enforce") is True for r in rules)

    def project_iam_bindings(self, project: str) -> list[dict[str, Any]]:
        d = self.transport(
            "POST", f"{CRM}/{project}:getIamPolicy", {"options": {"requestedPolicyVersion": 3}}
        )
        return _list(d.get("bindings"))


def project_of(parent: str) -> str:
    """`projects/<number>`: the APIs answer with project numbers, so names compare exactly."""
    num = parent.removeprefix("projects/")
    if not parent.startswith("projects/") or not num.isdigit():
        raise GoogleApiError(f"parent must be projects/<project number> for live checks, got {parent!r}")
    return parent


def project_target(parent: str) -> str:
    return f"//cloudresourcemanager.googleapis.com/{project_of(parent)}"


def policy_name(cfg: Config) -> str:
    return f"{project_of(cfg.parent)}/locations/global/accessPolicies/{cfg.policy_id}"


# --------------------------------------------------------------------------- preflight


@dataclass(frozen=True)
class Finding:
    code: str
    message: str


def preflight(client: GoogleClient, cfg: Config) -> list[Finding]:
    """Checks before apply; any finding refuses it."""
    project = project_of(cfg.parent)
    out: list[Finding] = []
    try:
        name, enforced = BINDINGS_CONSTRAINT, client.constraint_enforced(project, BINDINGS_CONSTRAINT)
    except GoogleApiError as e:
        if e.status not in (400, 404):
            raise
        name, enforced = BINDINGS_CONSTRAINT_ALT, client.constraint_enforced(project, BINDINGS_CONSTRAINT_ALT)
    if enforced:
        out.append(
            Finding(
                "GOOGLE-BINDINGS-DISABLED",
                f"the managed constraint {name} is enforced on {project}: access policies "
                "cannot be bound, so nothing the plan grants or denies would take effect",
            )
        )
    ours = policy_name(cfg)
    others = {
        str(b.get("policy"))
        for b in client.access_bindings(project, cfg.binding_target)
        if str(b.get("policy")) != ours
    }
    if len(others) >= MAX_ACCESS_POLICIES_PER_RESOURCE:
        out.append(
            Finding(
                "GOOGLE-BINDING-LIMIT",
                f"{cfg.binding_target} already has {len(others)} other access policies bound "
                f"(limit {MAX_ACCESS_POLICIES_PER_RESOURCE}): the plan's policy cannot be bound",
            )
        )
    return out


# --------------------------------------------------------------------------- drift


def _rule_key(r: dict[str, Any]) -> str:
    """A rule's meaning, without description or ordering."""
    op = cast("dict[str, Any]", r.get("operation") or {})
    cond = {
        str(k): str(cast("dict[str, Any]", v).get("expression", ""))
        for k, v in cast("dict[str, Any]", r.get("conditions") or {}).items()
        if isinstance(v, dict)
    }
    return json.dumps(
        {
            "effect": str(r.get("effect")),
            "principals": sorted(_strs(r.get("principals"))),
            "excludedPrincipals": sorted(_strs(r.get("excludedPrincipals"))),
            "permissions": sorted(_strs(op.get("permissions"))),
            "excludedPermissions": sorted(_strs(op.get("excludedPermissions"))),
            "conditions": cond,
        },
        sort_keys=True,
    )


def may_grant_egress(rule: dict[str, Any]) -> bool:
    """Could this rule's operation include egressViaIAP? Wildcards and roles count (conservative)."""
    op = cast("dict[str, Any]", rule.get("operation") or {})
    excluded = set(_strs(op.get("excludedPermissions")))
    if PERMISSION in excluded:
        return False
    for p in _strs(op.get("permissions")):
        if p == PERMISSION or p.startswith("role:") or p in ("*", "*.*"):
            return True
        if p.startswith("iap.googleapis.com/") and "*" in p:
            return True
    return False


@dataclass(frozen=True)
class DriftItem:
    kind: str
    fails_open: bool
    detail: dict[str, Any]


@dataclass
class DriftResult:
    items: list[DriftItem] = field(default_factory=list[DriftItem])
    not_checked: list[str] = field(default_factory=list[str])

    @property
    def passed(self) -> bool:
        return not any(i.fails_open for i in self.items)

    def to_json(self) -> dict[str, Any]:
        return {
            "drift": [{"kind": i.kind, "fails_open": i.fails_open, **i.detail} for i in self.items],
            "not_checked": self.not_checked,
        }


NOT_CHECKED = [
    "dry-run / enforcement mode of the access policy (no documented API field; authztools-1bp.24)",
    "Agent Registry contents (no documented API found; authztools-1bp.25)",
    "roles/iap.egressor on individual Agent Registry resources (only the project allow policy is read)",
    "access policies bound at folder or organization level",
]


def drift(client: GoogleClient, plan: GooglePlan) -> DriftResult:
    """Compare the deployed access policies, bindings and classic grants with the plan."""
    cfg = plan.config
    project = project_of(cfg.parent)
    ours = policy_name(cfg)
    res = DriftResult(not_checked=list(NOT_CHECKED))
    policies = {str(p.get("name")): p for p in client.access_policies(project)}
    live = policies.get(ours)

    want: dict[str, dict[str, Any]] = {}
    for r in plan.to_json()["policy"]["rules"]:
        want[_rule_key(r)] = r
    if live is None:
        res.items.append(DriftItem("missing-policy", True, {"policy": ours}))
    else:
        have = {
            _rule_key(r): r for r in _list(cast("dict[str, Any]", live.get("details") or {}).get("rules"))
        }
        for k in sorted(have.keys() - want.keys()):
            r = have[k]
            allow = r.get("effect") == "ALLOW"
            res.items.append(
                DriftItem(
                    "excess-allow-rule" if allow else "extra-deny-rule", allow, {"policy": ours, "rule": r}
                )
            )
        for k in sorted(want.keys() - have.keys()):
            r = {key: v for key, v in want[k].items() if key != "source_rules"}
            deny = r.get("effect") == "DENY"
            res.items.append(
                DriftItem(
                    "missing-deny-rule" if deny else "missing-allow-rule", deny, {"policy": ours, "rule": r}
                )
            )

    targets = [cfg.binding_target, project_target(cfg.parent)]
    bound: dict[str, set[str]] = {}
    for t in dict.fromkeys(targets):
        for b in client.access_bindings(project, t):
            bound.setdefault(str(b.get("policy")), set()).add(t)
    if cfg.binding_target not in bound.get(ours, set()):
        res.items.append(DriftItem("missing-binding", True, {"policy": ours, "target": cfg.binding_target}))
    for extra in sorted(bound.get(ours, set()) - {cfg.binding_target}):
        # e.g. also bound to the project: its ALLOW rules then apply at every gateway in it
        res.items.append(DriftItem("unexpected-binding", True, {"policy": ours, "target": extra}))
    for p, ts in sorted(bound.items()):
        if p == ours:
            continue
        pol = policies.get(p)
        rules = _list(cast("dict[str, Any]", (pol or {}).get("details") or {}).get("rules"))
        if pol is None:
            # bound but not readable in this project: it may grant anything
            res.items.append(
                DriftItem("foreign-policy-unreadable", True, {"policy": p, "targets": sorted(ts)})
            )
            continue
        for r in rules:
            if r.get("effect") == "ALLOW" and may_grant_egress(r):
                res.items.append(
                    DriftItem("foreign-allow", True, {"policy": p, "targets": sorted(ts), "rule": r})
                )
            elif r.get("effect") == "DENY" and may_grant_egress(r):
                res.items.append(
                    DriftItem("foreign-deny", False, {"policy": p, "targets": sorted(ts), "rule": r})
                )

    for b in client.project_iam_bindings(project):
        if b.get("role") == EGRESSOR and _strs(b.get("members")):
            res.items.append(
                DriftItem(
                    "classic-egressor-grant",
                    True,
                    {
                        "role": EGRESSOR,
                        "members": sorted(_strs(b.get("members"))),
                        "condition": b.get("condition"),
                    },
                )
            )
    return res

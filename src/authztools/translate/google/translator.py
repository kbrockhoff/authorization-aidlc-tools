"""Source Cedar (agent plane) -> Google Agent Gateway IAM Unified Access
Policy (UAP) plan (authztools-emn; ADR-0002 decision 1).

Google's egress gateway sees only the **agent identity** and the tool
(server, name, server-declared annotations). It sees neither the end user
nor the tool arguments. So:

- a tool whose source decision reads **tool arguments** (`context`) gets no
  ALLOW rule: denied on Google, reported untranslatable (A2);
- mode `accept` (default): a tool whose decision depends on the **end user**
  gets no ALLOW rule either, and is reported as an acknowledged gap;
- mode `role-class` (opt-in): the agent is split into one identity per role
  class. A class's identity gets an ALLOW for a tool only if **every**
  member of the class is allowed by the whole source policy set (forbids
  included). The class -> identity -> members mapping is a `data-binding`
  assumption in the trust base;
- an unconditional forbid on an annotated action group (e.g. Destructive ->
  `destructive_hint`) becomes a DENY on the annotation, which also covers
  tools added later, plus a DENY by name for today's tools (annotations
  are server-declared, hole class 8c.5).

Soundness (I6) is checked exhaustively on the snapshot against a model of
UAP evaluation: DRY_RUN enforces nothing; any matching DENY denies; else
any matching ALLOW allows; else deny.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import yaml

from authztools.ir.expr import leaves
from authztools.ir.policy import CedarLeaf, Rule, read_policies
from authztools.toolchain import Decision, Toolchain

PERMISSION = "iap.googleapis.com/resources.egressViaIAP"
MODES = ("accept", "role-class")


class GoogleError(ValueError):
    """The configuration or source cannot be translated; nothing is emitted."""


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def _strs(v: object) -> list[str]:
    return [str(x) for x in cast("list[object]", v)] if isinstance(v, list) else []


@dataclass(frozen=True)
class RoleClass:
    name: str
    identity: str
    members: tuple[str, ...]  # source principal ids


@dataclass(frozen=True)
class Config:
    mode: str
    parent: str
    binding_target: str
    all_agents: str  # principalSet covering every agent identity
    default_identity: str  # the agent identity of users in no role class
    mcp_server: str
    tool_group: str
    tool_prefix: str
    sentinels: frozenset[str]
    annotations: dict[str, str]  # source action group -> tool annotation
    classes: tuple[RoleClass, ...] = ()
    policy_id: str = ""  # the access policy the tool owns (apply creates it; drift reads it)


def load_config(text: str) -> Config:
    d = _o(yaml.safe_load(text))
    mode = str(d.get("mode", "accept"))
    if mode not in MODES:
        raise GoogleError(f"mode must be one of {MODES}")
    classes = tuple(
        RoleClass(str(n), str(_o(c)["identity"]), tuple(_strs(_o(c).get("members"))))
        for n, c in _o(d.get("role_classes")).items()
    )
    if mode == "role-class" and not classes:
        raise GoogleError("mode role-class needs role_classes")
    seen: dict[str, str] = {}
    for c in classes:
        if not c.members:
            raise GoogleError(f"role class {c.name} has no members")
        for m in c.members:
            if m in seen:
                raise GoogleError(
                    f"{m} is in role classes {seen[m]} and {c.name}: routing must be unambiguous"
                )
            seen[m] = c.name
    return Config(
        mode=mode,
        parent=str(d["parent"]),
        binding_target=str(d["binding_target"]),
        all_agents=str(d["all_agents"]),
        default_identity=str(d["default_identity"]),
        mcp_server=str(d["mcp_server"]),
        policy_id=str(d.get("policy_id") or f"authztools-{d['mcp_server']}"),
        tool_group=str(d["tool_group"]),
        tool_prefix=str(d.get("tool_prefix", "")),
        sentinels=frozenset(_strs(d.get("sentinels"))),
        annotations={str(k): str(v) for k, v in _o(d.get("annotations")).items()},
        classes=classes,
    )


# --------------------------------------------------------------------------- schema view


def _actions(schema: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {k: _o(v) for k, v in _o(_o(schema.get("")).get("actions")).items()}


def _groups_of(acts: dict[str, dict[str, Any]], a: str) -> set[str]:
    out: set[str] = set()
    todo = [a]
    while todo:
        for m in cast("list[object]", acts.get(todo.pop(), {}).get("memberOf", [])):
            g = str(_o(m).get("id"))
            if g not in out:
                out.add(g)
                todo.append(g)
    return out


def _tools(schema: dict[str, Any], cfg: Config) -> list[str]:
    acts = _actions(schema)
    return [a for a, s in acts.items() if s.get("appliesTo") and cfg.tool_group in _groups_of(acts, a)]


def _rule_tools(rule: Rule, acts: dict[str, dict[str, Any]], tools: list[str]) -> list[str] | None:
    a = rule.action
    if a.get("op") == "All":
        return list(tools) if rule.resource.get("op") == "All" else None
    ids = _strs([_o(x).get("id") for x in cast("list[object]", a.get("entities", []))])
    if "entity" in a:
        ids.append(str(_o(a["entity"])["id"]))
    out = [t for t in tools if t in ids or _groups_of(acts, t) & set(ids)]
    return out or None


def _reads(rule: Rule) -> set[str]:
    out: set[str] = set()
    for lf, _ in leaves(rule.condition):
        if isinstance(lf, CedarLeaf):
            out |= {v for v in ("principal", "context") if lf.reads(v)}
    return out


# --------------------------------------------------------------------------- plan


@dataclass(frozen=True)
class UapRule:
    description: str
    effect: str  # ALLOW | DENY
    principals: tuple[str, ...]
    tool_names: tuple[str, ...] = ()  # matches when the tool is one of these
    annotation: str | None = None  # or when this annotation is true
    source_rules: tuple[str, ...] = ()

    def expression(self, server: str) -> str:
        e = f"destination.agent_registry.mcp_server.name == {json.dumps(server)}"
        if self.annotation:
            return f"{e} && destination.agent_registry.mcp_server.tool.annotations.{self.annotation} == true"
        names = ", ".join(json.dumps(n) for n in self.tool_names)
        return f"{e} && destination.agent_registry.mcp_server.tool.name in [{names}]"


@dataclass
class GooglePlan:
    config: Config
    rules: list[UapRule]
    report: list[dict[str, Any]]
    enforcement_mode: str = "ENFORCED"
    i6: dict[str, Any] | None = None

    def to_json(self) -> dict[str, Any]:
        c = self.config
        rules = [
            {
                "description": r.description,
                "effect": r.effect,
                "principals": list(r.principals),
                "operation": {"permissions": [PERMISSION]},
                "conditions": {"iap.googleapis.com": {"expression": r.expression(c.mcp_server)}},
                "source_rules": list(r.source_rules),
            }
            for r in self.rules
        ]
        binding = {
            "target": c.binding_target,
            "policyKind": "ACCESS",
            "iamEnforcementMode": self.enforcement_mode,
        }
        return {
            "format": "authztools/google-uap-plan/1",
            "mode": c.mode,
            "policy": {"parent": c.parent, "rules": rules},
            "binding": binding,
            "agent_identities": {k.name: k.identity for k in c.classes} | {"default": c.default_identity},
            "translation_report": self.report,
            "untranslatable": [r for r in self.report if r["status"] == "untranslatable"],
            "trust_base": self.trust_base(),
            "I6": self.i6,
        }

    def trust_base(self) -> list[dict[str, str]]:
        out = [
            _tb("platform-model", "UAP evaluation: DRY_RUN enforces nothing; DENY rules first, then ALLOW; "
                "default deny at egress"),
            _tb("platform-model", "tool annotations are server-declared (hole class 8c.5); annotation DENY "
                "rules are doubled by name for today's tools"),
            _tb("compensating-control", "end-user and argument checks that Google cannot see are left to the "
                "delegated token's scopes and the tool itself; never counted as enforcement"),
        ]  # fmt: skip
        if self.config.mode == "role-class":
            for k in self.config.classes:
                out.append(_tb("data-binding", f"the platform routes users {list(k.members)} (role class "
                               f"{k.name}) to agent identity {k.identity}, and nobody else"))  # fmt: skip
            out.append(_tb("data-binding", "users in no role class use the default agent identity "
                           f"{self.config.default_identity}"))  # fmt: skip
        return out


def _tb(kind: str, text: str) -> dict[str, str]:
    return {"kind": kind, "text": text}


def _decide(tc: Toolchain, policies: Path, entities: Path, principal: str, tool: str, ptype: str) -> Decision:
    """Source decision for a tool whose rules do not read context (any context will do)."""
    p, a = f"{ptype}::{json.dumps(principal)}", f"Action::{json.dumps(tool)}"
    return tc.cedar.authorize(policies, entities, p, a, 'Gateway::"gateway"', {"input": {}}).decision


def _action_ids(rule: Rule) -> list[str]:
    ids = _strs([_o(x).get("id") for x in cast("list[object]", rule.action.get("entities", []))])
    if "entity" in rule.action:
        ids.append(str(_o(rule.action["entity"])["id"]))
    return ids


@dataclass
class _Source:
    cfg: Config
    tools: list[str]
    agent: list[tuple[Rule, list[str]]]
    principals: list[str]
    ptype: str

    def name(self, tool: str) -> str:
        return tool.removeprefix(self.cfg.tool_prefix)


def _load(tc: Toolchain, schema: dict[str, Any], policies: Path, entities: Path, cfg: Config) -> _Source:
    acts = _actions(schema)
    tools = _tools(schema, cfg)
    agent: list[tuple[Rule, list[str]]] = []
    for r in read_policies(tc.cedar.translate_policy(policies)):
        ts = _rule_tools(r, acts, tools)
        if ts is not None:
            agent.append((r, ts))
    ptypes = {str(_o(acts[t].get("appliesTo")).get("principalTypes", [""])[0]) for t in tools}
    if len(ptypes) != 1:
        raise GoogleError(f"agent tools must share one principal type, got {sorted(ptypes)}")
    ptype = next(iter(ptypes))
    ents = cast("list[dict[str, Any]]", json.loads(entities.read_text()))
    principals = sorted(str(e["uid"]["id"]) for e in ents if e["uid"]["type"] == ptype)
    for k in cfg.classes:
        missing = set(k.members) - set(principals)
        if missing:
            raise GoogleError(f"role class {k.name}: {sorted(missing)} not in the entity snapshot")
    return _Source(cfg, tools, agent, principals, ptype)


def _deny_rules(src: _Source) -> tuple[list[UapRule], list[dict[str, Any]]]:
    """Unconditional forbids: annotation DENY (covers future tools) plus DENY by name."""
    cfg, out, report = src.cfg, list[UapRule](), list[dict[str, Any]]()
    everyone = (cfg.all_agents,)
    for r, ts in src.agent:
        if r.effect != "forbid" or _reads(r):
            continue
        for g in _action_ids(r):
            if g in cfg.annotations:
                ann = cfg.annotations[g]
                desc = f"[{r.id}] deny tools annotated {ann} (covers tools added later)"
                out.append(UapRule(desc, "DENY", everyone, annotation=ann, source_rules=(r.id,)))
        names = tuple(src.name(t) for t in ts if t not in cfg.sentinels)
        if names:
            out.append(UapRule(f"[{r.id}] deny by name", "DENY", everyone, names, source_rules=(r.id,)))
        report.append({"rule": r.id, "status": "translated", "via": "UAP DENY"})
    return out, report


def _grants(tc: Toolchain, src: _Source, policies: Path, entities: Path) -> list[UapRule]:
    cfg = src.cfg
    reads: dict[str, set[str]] = {t: set() for t in src.tools}
    by_tool: dict[str, list[str]] = {t: [] for t in src.tools}
    for r, ts in src.agent:
        for t in ts:
            reads[t] |= _reads(r)
            by_tool[t].append(r.id)
    grants: dict[tuple[str, ...], list[str]] = {}  # (identity, *rules) -> tools

    def allowed(principal: str, tool: str) -> bool:
        return _decide(tc, policies, entities, principal, tool, src.ptype) is Decision.ALLOW

    for t in (t for t in src.tools if t not in cfg.sentinels):
        if "context" in reads[t]:
            continue
        if "principal" not in reads[t]:
            if allowed(src.principals[0], t):
                grants.setdefault((cfg.all_agents, *by_tool[t]), []).append(t)
            continue
        if cfg.mode == "role-class":
            for k in cfg.classes:
                if all(allowed(m, t) for m in k.members):
                    grants.setdefault((k.identity, *by_tool[t]), []).append(t)
    out: list[UapRule] = []
    for (identity, *srcs), ts in grants.items():
        label = next((k.name for k in cfg.classes if k.identity == identity), "every agent")
        names = tuple(src.name(t) for t in ts)
        out.append(
            UapRule(
                f"allow {', '.join(names)} for {label}", "ALLOW", (identity,), names, source_rules=tuple(srcs)
            )
        )
    return out


_NO_ALLOW = "no ALLOW for these tools: denied on Google (fail closed)"


def _report(src: _Source, rules: list[UapRule]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r, ts in src.agent:
        reads = _reads(r)
        if r.effect == "forbid" and not reads:
            continue  # reported with its DENY rules
        entry: dict[str, Any] = {"rule": r.id, "tools": [src.name(t) for t in ts], "reads": sorted(reads)}
        granted = sorted(u.description for u in rules if u.effect == "ALLOW" and r.id in u.source_rules)
        if r.effect == "forbid":
            via = "withheld ALLOW: no identity is granted a tool for which any of its users would be denied"
            entry |= {"status": "translated", "via": via}
        elif "context" in reads:
            why = "condition on tool arguments: UAP has no argument attributes"
            entry |= {
                "status": "untranslatable",
                "acknowledged": True,
                "reason": why,
                "effect_on_target": _NO_ALLOW,
            }
        elif "principal" in reads and src.cfg.mode != "role-class":
            why = "condition on the end user: Google egress sees only the agent identity"
            entry |= {
                "status": "untranslatable",
                "acknowledged": True,
                "reason": why,
                "effect_on_target": _NO_ALLOW,
            }
        elif granted:
            entry |= {"status": "translated", "via": granted}
        else:
            entry |= {"status": "not-granted", "via": "no role class whose every member is allowed"}
        out.append(entry)
    return out


def translate(
    tc: Toolchain,
    schema_path: Path,
    policies: Path,
    entities: Path,
    config_text: str,
    *,
    check: bool = True,
) -> GooglePlan:
    cfg = load_config(config_text)
    schema = tc.cedar.translate_schema(schema_path)
    src = _load(tc, schema, policies, entities, cfg)
    denies, deny_report = _deny_rules(src)
    rules = denies + _grants(tc, src, policies, entities)
    plan = GooglePlan(cfg, rules, deny_report + _report(src, rules))
    if check:
        plan.i6 = check_soundness(tc, plan, schema, policies, entities)
    return plan


# --------------------------------------------------------------------------- soundness


def uap_allows(plan: GooglePlan, identity: str, tool_name: str, annotations: set[str]) -> bool:
    """Model of UAP evaluation at the egress gateway."""
    if plan.enforcement_mode == "DRY_RUN":
        return True

    def match(r: UapRule) -> bool:
        if not any(p in (plan.config.all_agents, identity) for p in r.principals):
            return False
        return (r.annotation in annotations) if r.annotation else tool_name in r.tool_names

    if any(match(r) for r in plan.rules if r.effect == "DENY"):
        return False
    return any(match(r) for r in plan.rules if r.effect == "ALLOW")


def check_soundness(
    tc: Toolchain, plan: GooglePlan, schema: dict[str, Any], policies: Path, entities: Path
) -> dict[str, Any]:
    """Exhaustive over the snapshot: every user x every tool (sentinels included).

    Google allow => the source allows, for every context: a tool is only ever
    allowed when no rule for it reads context, so one evaluation covers all.
    """
    cfg = plan.config
    acts = _actions(schema)
    tools = _tools(schema, cfg)
    ents = cast("list[dict[str, Any]]", json.loads(entities.read_text()))
    ptype = str(_o(acts[tools[0]].get("appliesTo")).get("principalTypes", [""])[0])
    route = {m: k.identity for k in cfg.classes for m in k.members} if cfg.mode == "role-class" else {}
    rules = read_policies(tc.cedar.translate_policy(policies))
    ctx_tools = {t for r in rules if "context" in _reads(r) for t in (_rule_tools(r, acts, tools) or [])}
    unsound: list[dict[str, str]] = []
    gaps = n = 0
    for e in ents:
        if e["uid"]["type"] != ptype:
            continue
        p = str(e["uid"]["id"])
        identity = route.get(p, cfg.default_identity)
        for t in tools:
            n += 1
            ann = {cfg.annotations[g] for g in _groups_of(acts, t) if g in cfg.annotations}
            g = uap_allows(plan, identity, t.removeprefix(cfg.tool_prefix), ann)
            if t in ctx_tools:
                if g:
                    why = "allowed although the source decision depends on tool arguments"
                    unsound.append({"principal": p, "identity": identity, "tool": t, "why": why})
                continue
            s = _decide(tc, policies, entities, p, t, ptype) is Decision.ALLOW
            if g and not s:
                unsound.append({"principal": p, "identity": identity, "tool": t, "why": "source denies"})
            gaps += s and not g
    return {
        "assurance": "exhaustive (snapshot)",
        "requests": n,
        "status": "proved" if not unsound else "refuted",
        "unsound": unsound,
        "completeness_gaps": gaps,
    }

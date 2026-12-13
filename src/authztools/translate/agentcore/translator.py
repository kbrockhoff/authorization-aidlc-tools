"""Source Cedar (agent plane) -> AgentCore-restricted Cedar (authztools-53q).

AgentCore restrictions (docs/research/agentcore-policy.md):

- namespace `AgentCore`; the principal is `AgentCore::OAuthUser` with no
  attributes: every JWT claim is a **string tag** (numbers and booleans are
  stringified; arrays become JSON text, testable only with `like`);
- tools are concrete actions; there are no custom action groups, so source
  groups are expanded to their current member tools;
- the resource is the gateway; one statement per policy.

How each source principal attribute is carried as a claim is declared in
`agentcore.yaml` (`claims`), never guessed:

    string   role: "sales_analyst_us"       -> getTag("role") == "…"
    enum     employment: "employee"         -> getTag("employment") == "employee"
    bool     pii_access: true               -> getTag("pii_access") == "true"
    rank     clearance: 2 (values [0,1,2])  -> getTag("clearance") == "2" || …
    set      domains: ["sales"]             -> getTag("domains") like "*\\"sales\\"*"

Pipeline per agent rule: rounding-safe number bounds (`bounds.tighten`, in
negation normal form); each principal leaf rewritten to tag tests; a leaf
that cannot be expressed is folded fail closed and reported (`ir.fold`);
then fail-closed tag guards (a permit requires every tag it reads; a forbid
fires when one is missing, since a `getTag` error would otherwise skip it).

Soundness (I6, `prove`): a bridge schema gives `OAuthUser` both the source
attributes and string tags; the source agent rules are renamed into the
`AgentCore` namespace; the claim-encoding assumptions (forbids stating how
a present claim encodes its attribute) are added to the AgentCore side.
SymCC proves `AgentCore output + assumptions => source` for every tool,
including sentinel tools that do not exist yet.
"""

from __future__ import annotations

import copy
import json
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import yaml

from authztools.ir.expr import FALSE, TRUE, And, Const, Folding, Not, Or, fold, leaves, simplify
from authztools.ir.policy import CedarLeaf, Rule, read_policies, to_cedar
from authztools.toolchain import ProofStatus, Toolchain
from authztools.translate.agentcore.bounds import BoundChange, render_condition, tighten

NS = "AgentCore"
KINDS = ("string", "enum", "bool", "rank", "set")


class AgentCoreError(ValueError):
    """The configuration or the source cannot be translated; nothing is emitted."""


def _o(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


# --------------------------------------------------------------------------- configuration


@dataclass(frozen=True)
class Claim:
    attribute: str
    kind: str  # string | enum | bool | rank | set
    values: tuple[str, ...] = ()  # enum / set members, or rank values (as text)
    enum_type: str | None = None  # entity type of enum / set members


@dataclass(frozen=True)
class Config:
    gateway_arn: str
    principal_type: str
    tool_group: str  # source action group whose members are the gateway's tools
    sentinels: frozenset[str]  # tools that do not exist yet: proved, never emitted
    claims: dict[str, Claim]
    exact_params: frozenset[str] = frozenset()


def load_config(text: str, schema: dict[str, Any]) -> Config:
    doc = _o(yaml.safe_load(text))
    body = _o(schema.get(""))
    types = _o(body.get("entityTypes"))
    ptype = str(doc.get("principal_type", ""))
    if ptype not in types:
        raise AgentCoreError(f"principal_type {ptype!r} is not an entity type")
    attrs = _o(_o(_o(types[ptype]).get("shape")).get("attributes"))
    claims: dict[str, Claim] = {}
    for name, spec_raw in _o(doc.get("claims")).items():
        spec = {"kind": spec_raw} if isinstance(spec_raw, str) else _o(spec_raw)
        kind = str(spec.get("kind"))
        if kind not in KINDS:
            raise AgentCoreError(f"claim {name}: kind must be one of {KINDS}")
        a = _o(attrs.get(name))
        if not a:
            raise AgentCoreError(f"claim {name}: {ptype} has no attribute {name!r}")
        ty, nm = a.get("type"), a.get("name")
        if kind in ("enum", "set"):
            elem = _o(a.get("element")) if kind == "set" else a
            et = str(elem.get("name"))
            if kind == "set" and ty != "Set":
                raise AgentCoreError(f"claim {name}: kind set needs a Set attribute")
            members = _o(types.get(et)).get("enum")
            if not isinstance(members, list):
                raise AgentCoreError(f"claim {name}: {et} must be an enumerated entity type")
            claims[name] = Claim(name, kind, tuple(str(x) for x in cast("list[object]", members)), et)
        elif kind == "rank":
            values = spec.get("values")
            if nm != "Long" and ty != "Long":
                raise AgentCoreError(f"claim {name}: kind rank needs a Long attribute")
            if not isinstance(values, list) or not values:
                raise AgentCoreError(f"claim {name}: kind rank needs `values` (the finite domain)")
            raw = cast("list[object]", values)
            ranks = [v for v in raw if isinstance(v, int) and not isinstance(v, bool)]
            if len(ranks) != len(raw):
                raise AgentCoreError(f"claim {name}: rank values must be integers")
            claims[name] = Claim(name, kind, tuple(str(v) for v in ranks))
        elif kind == "bool":
            if nm != "Bool" and ty != "Boolean":
                raise AgentCoreError(f"claim {name}: kind bool needs a Bool attribute")
            claims[name] = Claim(name, kind)
        else:
            if nm != "String" and ty != "String":
                raise AgentCoreError(f"claim {name}: kind string needs a String attribute")
            claims[name] = Claim(name, kind)
    return Config(
        gateway_arn=str(doc["gateway_arn"]),
        principal_type=ptype,
        tool_group=str(doc["tool_group"]),
        sentinels=frozenset(str(s) for s in cast("list[object]", doc.get("sentinels", []))),
        claims=claims,
        exact_params=frozenset(str(s) for s in cast("list[object]", doc.get("exact_params", []))),
    )


# --------------------------------------------------------------------------- schema view


def _actions(schema: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {k: _o(v) for k, v in _o(_o(schema.get("")).get("actions")).items()}


def _groups_of(actions: dict[str, dict[str, Any]], a: str) -> set[str]:
    out: set[str] = set()
    todo = [a]
    while todo:
        for m in cast("list[object]", actions.get(todo.pop(), {}).get("memberOf", [])):
            g = str(_o(m).get("id"))
            if g not in out:
                out.add(g)
                todo.append(g)
    return out


def tools(schema: dict[str, Any], cfg: Config, sentinels: bool = False) -> list[str]:
    acts = _actions(schema)
    out = [a for a, s in acts.items() if s.get("appliesTo") and cfg.tool_group in _groups_of(acts, a)]
    return [a for a in out if sentinels or a not in cfg.sentinels]


def _applies_to(schema: dict[str, Any], tools_: list[str], key: str) -> set[str]:
    acts = _actions(schema)
    return {str(x) for t in tools_ for x in cast("list[object]", _o(acts[t].get("appliesTo")).get(key, []))}


def _scope_type(scope: dict[str, Any]) -> str | None:
    """The entity type a `==` / `is` scope names (None for `All` or a bare `in`)."""
    if scope.get("op") == "is":
        return str(scope["entity_type"])
    if scope.get("op") == "==":
        return str(_o(scope.get("entity")).get("type"))
    return None


def _agent_tools(rule: Rule, schema: dict[str, Any], cfg: Config, sentinels: bool) -> list[str] | None:
    """The tools an agent rule applies to, or None if its scope overlaps no tool request.

    Rules are selected by overlap with tool request environments, not by syntax: an
    all-action rule or an action list mixing data actions and tools also applies to the
    tools. A scope that overlaps tools but cannot be represented safely in AgentCore
    (a specific principal or resource, or `in` a principal/resource group) is refused.
    """
    acts = _actions(schema)
    every = tools(schema, cfg, sentinels=True)
    a = rule.action
    if a.get("op") == "All":
        covered = list(every)
    elif a.get("op") in ("==", "in"):
        ids = {str(_o(e)["id"]) for e in cast("list[object]", a.get("entities", []))}
        if "entity" in a:
            ids.add(str(_o(a["entity"])["id"]))
        covered = [t for t in every if t in ids or (a["op"] == "in" and _groups_of(acts, t) & ids)]
    else:
        raise AgentCoreError(f"{rule.id}: action scope {a.get('op')} is not supported")
    if not covered:
        return None
    for name, scope, types in (
        ("principal", rule.principal, _applies_to(schema, covered, "principalTypes")),
        ("resource", rule.resource, _applies_to(schema, covered, "resourceTypes")),
    ):
        op, ty = scope.get("op"), _scope_type(scope)
        if op == "All" or (op == "is" and "in" not in scope and ty in types):
            continue
        if ty is not None and ty not in types:
            return None  # e.g. `resource is Table`: no tool request has that type
        raise AgentCoreError(
            f"{rule.id}: {name} scope {scope} applies to tools {covered} but cannot be represented "
            "in AgentCore (only unscoped or `is` scopes are translated)"
        )
    return [t for t in covered if sentinels or t not in cfg.sentinels]


# --------------------------------------------------------------------------- claims


@dataclass(frozen=True)
class TagLeaf:
    text: str
    tags: frozenset[str]


@dataclass(frozen=True)
class Unexpressible:
    text: str
    reason: str


def _pattr(e: dict[str, Any]) -> str | None:
    dot = _o(e.get("."))
    return str(dot["attr"]) if dot and dot.get("left") == {"Var": "principal"} else None


def _literal(e: dict[str, Any]) -> object:
    v: object = e.get("Value")
    ent = _o(v).get("__entity")
    return f"{_o(ent)['type']}::{_o(ent)['id']}" if ent else v


def _tag(c: str) -> str:
    return f"principal.getTag({json.dumps(c)})"


def _any_of(texts: list[str]) -> str:
    return "false" if not texts else texts[0] if len(texts) == 1 else "(" + " || ".join(texts) + ")"


def _encode(claim: Claim, value: object) -> str | None:
    """The tag text a claim carries for a source value, or None if the value is outside the claim."""
    if claim.kind == "string":
        return value if isinstance(value, str) else None
    if claim.kind == "bool":
        return ("true" if value else "false") if isinstance(value, bool) else None
    if claim.kind == "rank":
        is_int = isinstance(value, int) and not isinstance(value, bool)
        return str(value) if is_int and str(value) in claim.values else None
    if claim.kind == "enum" and isinstance(value, str) and value.startswith(f"{claim.enum_type}::"):
        v = value.split("::", 1)[1]
        return v if v in claim.values else None
    return None


_CMP = {"==", "!=", "<", "<=", ">", ">="}
_FLIP = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}


def _need(cfg: Config, attr: str | None) -> Claim:
    if attr is None or attr not in cfg.claims:
        raise LookupError(f"principal.{attr} has no declared claim")
    return cfg.claims[attr]


def _compare_leaf(e: dict[str, Any], cfg: Config) -> TagLeaf | None:
    for op in _CMP:
        spec = _o(e.get(op))
        if not spec:
            continue
        left, right = _o(spec.get("left")), _o(spec.get("right"))
        o, attr, other = op, _pattr(left), right
        if attr is None:
            o, attr, other = _FLIP[op], _pattr(right), left
        c = _need(cfg, attr)
        a = c.attribute
        if "Value" not in other:
            raise LookupError(f"principal.{a} compared with a non-literal")
        value = _literal(other)
        if c.kind == "rank":
            if not isinstance(value, int) or isinstance(value, bool):
                raise LookupError(f"principal.{a} compared with a non-integer")
            ok = [v for v in c.values if _holds(int(v), o, value)]
            return TagLeaf(_any_of([f'{_tag(a)} == "{v}"' for v in ok]), frozenset({a}))
        if o not in ("==", "!="):
            raise LookupError(f"ordering on principal.{a} ({c.kind} claim)")
        enc = _encode(c, value)
        if enc is None:  # the claim can never carry this value
            return TagLeaf("false" if o == "==" else "true", frozenset())
        return TagLeaf(f"{_tag(a)} {o} {json.dumps(enc)}", frozenset({a}))
    return None


def _contains_leaf(e: dict[str, Any], cfg: Config) -> TagLeaf | None:
    spec = _o(e.get("contains"))
    if not spec:
        return None
    left, right = _o(spec.get("left")), _o(spec.get("right"))
    if _pattr(left) is not None:  # principal.set.contains(literal)
        c = _need(cfg, _pattr(left))
        a = c.attribute
        if c.kind != "set" or "Value" not in right:
            raise LookupError(f"principal.{a}.contains needs a set claim and a literal")
        member = str(_literal(right))
        if not member.startswith(f"{c.enum_type}::"):
            raise LookupError(f"principal.{a}.contains({member}) is not a {c.enum_type}")
        v = member.split("::", 1)[1]
        # The JSON text of an array claim contains the quoted member.
        return TagLeaf(f'{_tag(a)} like "*\\"{v}\\"*"', frozenset({a}))
    if _pattr(right) is not None and "Set" in left:  # [literals].contains(principal.attr)
        c = _need(cfg, _pattr(right))
        a = c.attribute
        items = [_o(x) for x in cast("list[object]", left["Set"])]
        if any("Value" not in x for x in items):
            raise LookupError("set literal with non-literal members")
        encs = [_encode(c, _literal(x)) for x in items]
        tests = [f"{_tag(a)} == {json.dumps(x)}" for x in encs if x is not None]
        return TagLeaf(_any_of(tests), frozenset({a}))
    return None


def claim_leaf(leaf: CedarLeaf, cfg: Config) -> CedarLeaf | TagLeaf | Unexpressible:
    """A source leaf over principal attributes as a test on string tags."""
    if not leaf.reads("principal"):
        return leaf
    e = leaf.ast
    try:
        attr = _pattr(e)
        if attr is not None:  # bare boolean attribute
            c = _need(cfg, attr)
            if c.kind != "bool":
                raise LookupError(f"principal.{attr} used as a condition but its claim is {c.kind}")
            return TagLeaf(f'{_tag(c.attribute)} == "true"', frozenset({c.attribute}))
        has = _o(e.get("has"))
        if has and has.get("left") == {"Var": "principal"}:
            a = _need(cfg, str(has["attr"])).attribute
            return TagLeaf(f"principal.hasTag({json.dumps(a)})", frozenset())
        out = _compare_leaf(e, cfg) or _contains_leaf(e, cfg)
        if out is None:
            raise LookupError(f"no claim encoding for `{leaf.text}`")
        return out
    except LookupError as err:
        return Unexpressible(leaf.text, str(err))


def _holds(x: int, op: str, y: int) -> bool:
    return {"==": x == y, "!=": x != y, "<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[op]


# --------------------------------------------------------------------------- translation


@dataclass
class TranslatedRule:
    source: str
    effect: str
    tools: list[str]
    tags: list[str]
    text: str
    bound_changes: list[BoundChange] = field(default_factory=list[BoundChange])
    foldings: list[Folding] = field(default_factory=list[Folding])


@dataclass
class AgentCoreTranslation:
    config: Config
    rules: list[TranslatedRule]
    skipped: list[tuple[str, str]]  # (rule, reason)
    schema: dict[str, Any]  # reconstructed AgentCore schema (JSON), current tools
    schema_with_sentinels: dict[str, Any]
    exact_assumed: set[str] = field(default_factory=set[str])
    source_rules: list[Rule] = field(default_factory=list[Rule])
    agent_tools: dict[str, list[str]] = field(default_factory=dict[str, list[str]])  # incl. sentinels
    source_schema: dict[str, Any] = field(default_factory=dict[str, Any])
    i6: ProofStatus | None = None
    i6_failing: list[str] = field(default_factory=list[str])

    def policies(self) -> str:
        return "\n\n".join(r.text for r in self.rules) + "\n"

    def files(self) -> dict[str, str]:
        out = {f"policies/{r.source}.cedar": r.text + "\n" for r in self.rules}
        out["agentcore.cedarschema.json"] = json.dumps(self.schema, indent=1) + "\n"
        out["summary.json"] = json.dumps(self.summary(), indent=1) + "\n"
        return out

    def summary(self) -> dict[str, Any]:
        return {
            "rules": [
                {
                    "source": r.source,
                    "effect": r.effect,
                    "tools": r.tools,
                    "tags": r.tags,
                    "bound_changes": [c.__dict__ for c in r.bound_changes],
                    "untranslatable": [
                        {"leaf": f.leaf, "reason": f.reason, "replaced_with": f.replaced_with}
                        for f in r.foldings
                    ],
                }
                for r in self.rules
            ],
            "skipped": [{"rule": a, "reason": b} for a, b in self.skipped],
            "trust_base": {
                "claim_encoding": {c.attribute: c.kind for c in self.config.claims.values()},
                "exact_number_params": sorted(self.exact_assumed),
                "agentcore_schema": "reconstructed from the source tool actions (UNVERIFIED shape)",
            },
            "I6_proof": None if self.i6 is None else self.i6.value,
        }

    def write(self, out: Path) -> None:
        for name, text in self.files().items():
            p = out / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)


def _guard(body: str, tags: Iterable[str], effect: str) -> str:
    ts = sorted(tags)
    if not ts:
        return body
    if effect == "permit":
        return " && ".join([*(f"principal.hasTag({json.dumps(t)})" for t in ts), f"({body})"])
    # A forbid fires when a tag it reads is missing; written as if-then-else so
    # the validator sees the hasTag guard before every getTag.
    for t in reversed(ts):
        body = f"if principal.hasTag({json.dumps(t)}) then ({body}) else true"
    return body


def _render_ac(e: Any) -> str:
    match e:
        case TagLeaf(text=t):
            return t
        case And(left=a, right=b):
            return f"({_render_ac(a)} && {_render_ac(b)})"
        case Or(left=a, right=b):
            return f"({_render_ac(a)} || {_render_ac(b)})"
        case Not(arg=a):
            return f"!({_render_ac(a)})"
        case _:
            return render_condition(e)


def _action_scope(ts: list[str]) -> str:
    acts = [f"{NS}::Action::{json.dumps(t)}" for t in ts]
    return f"action == {acts[0]}" if len(acts) == 1 else f"action in [{', '.join(acts)}]"


def translate_rule(rule: Rule, ts: list[str], cfg: Config, *, guards: bool = True) -> TranslatedRule:
    tight = tighten(rule, cfg.exact_params)
    foldings: list[Folding] = []

    def rewrite(e: Any) -> Any:
        match e:
            case And(left=a, right=b):
                return And(rewrite(a), rewrite(b))
            case Or(left=a, right=b):
                return Or(rewrite(a), rewrite(b))
            case Not(arg=a):
                return Not(rewrite(a))
            case CedarLeaf():
                return claim_leaf(e, cfg)
            case _:
                return e

    def unexpressible(leaf: Any) -> tuple[str, str] | None:
        return (leaf.text, leaf.reason) if isinstance(leaf, Unexpressible) else None

    cond = simplify(fold(rewrite(tight.condition), rule.effect, rule.id, unexpressible, foldings))
    cond = simplify(_fold_tag_constants(cond))
    tags = sorted({t for lf, _ in leaves(cond) if isinstance(lf, TagLeaf) for t in lf.tags})
    head = (f'@id("ac.{rule.id}")\n{rule.effect} (principal is {NS}::OAuthUser, {_action_scope(ts)}, '
            f'resource == {NS}::Gateway::{json.dumps(cfg.gateway_arn)})')  # fmt: skip
    if cond == TRUE:
        text = f"{head};"
    else:
        body = "false" if cond == FALSE else _render_ac(cond)
        text = f"{head}\nwhen {{ {_guard(body, tags, rule.effect) if guards else body} }};"
    return TranslatedRule(rule.id, rule.effect, ts, tags, text, tight.changes, tight.foldings + foldings)


def _fold_tag_constants(e: Any) -> Any:
    match e:
        case TagLeaf(text="false"):
            return FALSE
        case TagLeaf(text="true"):
            return TRUE
        case And(left=a, right=b):
            return And(_fold_tag_constants(a), _fold_tag_constants(b))
        case Or(left=a, right=b):
            return Or(_fold_tag_constants(a), _fold_tag_constants(b))
        case Not(arg=a):
            return Not(_fold_tag_constants(a))
        case _:
            return e


def agentcore_schema(
    schema: dict[str, Any], cfg: Config, *, sentinels: bool, bridge: bool = False
) -> dict[str, Any]:
    """Reconstruction of the AgentCore-generated schema (UNVERIFIED shape), as Cedar JSON.

    `bridge`: OAuthUser also carries the source principal attributes, and the
    source action groups exist, so the source rules can be stated in it.
    """
    body = _o(schema.get(""))
    src_types = _o(body.get("entityTypes"))
    acts = _actions(schema)
    user: dict[str, Any] = {"tags": {"type": "String"}}
    types: dict[str, Any] = {"OAuthUser": user, "IamEntity": {"shape": {"type": "Record", "attributes":
                             {"id": {"type": "String"}}}}, "Gateway": {}}  # fmt: skip
    actions: dict[str, Any] = {"CallTool": {}, cfg.tool_group: {"memberOf": [{"id": "CallTool"}]}}
    ts = tools(schema, cfg, sentinels=sentinels)
    if bridge:
        user["shape"] = copy.deepcopy(_o(src_types[cfg.principal_type]).get("shape"))
        for c in cfg.claims.values():
            if c.enum_type:
                types[c.enum_type] = copy.deepcopy(src_types[c.enum_type])
        groups = sorted({g for t in ts for g in _groups_of(acts, t)} - {cfg.tool_group})
        for g in groups:
            actions[g] = {}
    for t in ts:
        src = _o(acts[t].get("appliesTo"))
        member = [{"id": cfg.tool_group}]
        if bridge:
            member += [{"id": g} for g in sorted(_groups_of(acts, t)) if g != cfg.tool_group]
        applies = {
            "principalTypes": ["OAuthUser"],
            "resourceTypes": ["Gateway"],
            "context": copy.deepcopy(src.get("context", {})),
        }
        actions[t] = {"memberOf": member, "appliesTo": applies}
    return {NS: {"entityTypes": types, "actions": actions}}


def source_in_bridge(rules: list[Rule], agent: dict[str, list[str]]) -> str:
    """The source agent rules, renamed into the AgentCore namespace (proof only)."""
    out: list[str] = []
    prefix = f"{NS}::"
    for r in rules:
        if r.id not in agent or not agent[r.id]:
            continue
        # Scoped to the tools the rule covers: within tool request environments this is the rule itself.
        acts = [f"{prefix}Action::{json.dumps(i)}" for i in agent[r.id]]
        scope = f"action in [{', '.join(acts)}]"
        cond = _render_source(r.condition, prefix)
        out.append(f'@id("src.{r.id}")\n{r.effect} (principal, {scope}, resource)\nwhen {{ {cond} }};')
    return "\n\n".join(out) + "\n"


def _render_source(e: Any, prefix: str) -> str:
    match e:
        case And(left=a, right=b):
            return f"({_render_source(a, prefix)} && {_render_source(b, prefix)})"
        case Or(left=a, right=b):
            return f"({_render_source(a, prefix)} || {_render_source(b, prefix)})"
        case Not(arg=a):
            return f"!({_render_source(a, prefix)})"
        case Const(value=v):
            return "true" if v else "false"
        case CedarLeaf():
            text = to_cedar(e.ast, prefix)
            if text is None:
                raise AgentCoreError(f"cannot render source leaf {e.text}")
            return text
        case _:
            raise AgentCoreError(f"cannot render {e!r}")


def claim_assumptions(cfg: Config) -> str:
    """Trust base: how the IdP encodes each attribute when the claim is present."""
    p = f"{NS}::"
    lines = ["// ASSUMPTION (trust base): IdP claim encoding of directory attributes."]

    def forbid(cond: str) -> None:
        lines.append(f"forbid (principal, action, resource) when {{ {cond} }};")

    for c in cfg.claims.values():
        has, a = f"principal.hasTag({json.dumps(c.attribute)})", c.attribute
        if c.kind == "string":
            forbid(f"{has} && {_tag(a)} != principal.{a}")
        elif c.kind == "bool":
            forbid(f'{has} && (({_tag(a)} == "true") != principal.{a})')
        elif c.kind == "enum":
            for v in c.values:
                forbid(f'{has} && (({_tag(a)} == "{v}") != (principal.{a} == {p}{c.enum_type}::"{v}"))')
        elif c.kind == "rank":
            for v in c.values:
                forbid(f'{has} && (({_tag(a)} == "{v}") != (principal.{a} == {v}))')
            forbid(f"{has} && !({' || '.join(f'principal.{a} == {v}' for v in c.values)})")
        else:
            for v in c.values:
                member = f'{p}{c.enum_type}::"{v}"'
                forbid(f'{has} && (({_tag(a)} like "*\\"{v}\\"*") != principal.{a}.contains({member}))')
    return "\n".join(lines) + "\n"


def translate(
    tc: Toolchain,
    schema_path: Path,
    policies: Path,
    config_text: str,
    *,
    prove: bool = True,
    guards: bool = True,
) -> AgentCoreTranslation:
    schema = tc.cedar.translate_schema(schema_path)
    cfg = load_config(config_text, schema)
    rules = read_policies(tc.cedar.translate_policy(policies))
    out: list[TranslatedRule] = []
    skipped: list[tuple[str, str]] = []
    agent: dict[str, list[str]] = {}
    exact: set[str] = set()
    for r in rules:
        every = _agent_tools(r, schema, cfg, sentinels=True)
        if every is None:
            continue  # data-plane rule
        agent[r.id] = every
        current = [t for t in every if t not in cfg.sentinels]
        if not current:
            skipped.append((r.id, "applies only to tools that do not exist yet"))
            continue
        t = translate_rule(r, current, cfg, guards=guards)
        exact |= tighten(r, cfg.exact_params).exact_assumed
        if t.effect == "permit" and t.text.endswith("when { false };"):
            why = "; ".join(f"`{f.leaf}`: {f.reason}" for f in t.foldings) or "condition is false"
            skipped.append((r.id, f"permit folds to false after fail-closed folding ({why})"))
            continue
        out.append(t)
    result = AgentCoreTranslation(
        cfg, out, skipped, agentcore_schema(schema, cfg, sentinels=False),
        agentcore_schema(schema, cfg, sentinels=True), exact, rules, agent, schema,
    )  # fmt: skip
    if prove:
        result.i6, result.i6_failing = prove_i6(tc, result)
    return result


def prove_i6(tc: Toolchain, t: AgentCoreTranslation) -> tuple[ProofStatus, list[str]]:
    """SymCC: AgentCore output + claim-encoding assumptions => source, for every tool incl. sentinels."""
    schema, rules, agent = t.source_schema, t.source_rules, t.agent_tools
    failing: list[str] = []
    statuses: set[ProofStatus] = set()
    with tempfile.TemporaryDirectory(prefix="authztools-agentcore-") as d:
        bs = Path(d) / "bridge.cedarschema.json"
        bs.write_text(json.dumps(agentcore_schema(schema, t.config, sentinels=True, bridge=True)))
        lhs = Path(d) / "agentcore_plus_assumptions.cedar"
        lhs.write_text(t.policies() + "\n" + claim_assumptions(t.config))
        rhs = Path(d) / "source_in_bridge.cedar"
        rhs.write_text(source_in_bridge(rules, agent))
        for tool in tools(schema, t.config, sentinels=True):
            env = (f"{NS}::OAuthUser", f"{NS}::Action::{json.dumps(tool)}", f"{NS}::Gateway")
            r = tc.cedar.implies(env, bs, lhs, rhs)
            statuses.add(r.status)
            if r.status is not ProofStatus.PROVED:
                failing.append(f"{tool}: {r.status.value}")
    if not failing:
        return ProofStatus.PROVED, []
    return (
        ProofStatus.REFUTED if statuses <= {ProofStatus.PROVED, ProofStatus.REFUTED} else ProofStatus.ERROR
    ), failing

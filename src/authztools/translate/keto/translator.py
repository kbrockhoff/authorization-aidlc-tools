"""Cedar ReBAC policy + entity snapshot -> Ory Keto (OPL, tuples, keto.yml).

Pipeline:
1. Read the policies as Cedar's JSON AST and the ReBAC encoding from the
   schema (through the toolchain adapter).
2. Classify condition leaves: relationship (`includes` / `traverse`),
   entity-attribute (materialised into a relation for this snapshot with
   the real Cedar evaluator), or untranslatable (folded to the constant
   that makes Keto stricter, and reported).
3. Per (namespace, action): permit = (OR permits) && !(OR forbids).
4. Tuples from the entity hierarchy. Relations read under `!` are
   flattened to direct subject ids.
5. `max_read_depth` is computed from the data. `depth.check` must pass,
   or nothing is emitted.
6. Optionally prove I6 (Keto model + materialisation assumptions =>
   source) with SymCC for every request environment.
"""

from __future__ import annotations

import json
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from authztools.toolchain import Decision, ProofStatus, Toolchain
from authztools.translate.keto import depth, render
from authztools.translate.keto.encoding import Encoding, from_schema_json
from authztools.translate.keto.model import (
    FALSE,
    TRUE,
    And,
    Expr,
    KetoTuple,
    Mat,
    Not,
    Rel,
    TranslationError,
    Ttu,
    any_of,
    leaves,
    simplify,
)
from authztools.translate.keto.rules import Folding, Rule, read_rules
from authztools.translate.keto.tuples import flatten, from_entities


@dataclass(frozen=True)
class I6Result:
    status: ProofStatus  # proved only if every environment is proved
    failing: tuple[tuple[tuple[str, str, str], ProofStatus], ...] = ()


@dataclass
class KetoTranslation:
    encoding: Encoding
    permits: dict[tuple[str, str], Expr]
    sources: dict[tuple[str, str], list[str]]
    tuples: list[KetoTuple]
    negated_relations: frozenset[str]
    materialised: list[Mat]
    foldings: list[Folding]
    chain_edges: int
    traverse_hops: int
    max_read_depth: int
    model_schema: dict[str, Any]
    findings: list[depth.DepthFinding] = field(default_factory=list[depth.DepthFinding])
    i6: I6Result | None = None
    # (namespace, relation) -> polarities it is read with (True = under `!`)
    polarity: dict[tuple[str, str], frozenset[bool]] = field(
        default_factory=dict[tuple[str, str], frozenset[bool]]
    )

    @property
    def required_read_depth(self) -> int:
        return depth.required_read_depth(self.chain_edges, self.traverse_hops)

    @property
    def omitted_permits(self) -> list[str]:
        return [f"{ns}.{a}" for (ns, a), e in self.permits.items() if e == FALSE]

    def mat_polarity(self) -> dict[str, set[bool]]:
        pol: dict[str, set[bool]] = defaultdict(set)
        for body in self.permits.values():
            for leaf, neg in leaves(body):
                if isinstance(leaf, Mat):
                    pol[leaf.name].add(neg)
        return pol

    def files(self) -> dict[str, str]:
        pol = self.mat_polarity()
        model = render.cedar_model(self.permits)
        return {
            "namespaces.keto.ts": render.opl(
                self.encoding, self.tuples, self.permits, self.sources, [m.name for m in self.materialised]
            ),
            "tuples.json": json.dumps([t.to_json() for t in self.tuples], indent=1) + "\n",
            "keto.yml": render.keto_yml(self.max_read_depth),
            "keto_model.cedar": model,
            "keto_model_plus_assumptions.cedar": model
            + render.assumptions((m, pol[m.name]) for m in self.materialised),
            "model.cedarschema.json": json.dumps(self.model_schema, indent=1) + "\n",
            "summary.json": json.dumps(self.summary(), indent=1) + "\n",
        }

    def summary(self) -> dict[str, Any]:
        return {
            "tuples": len(self.tuples),
            "longest_subject_set_chain_edges": self.chain_edges,
            "traverse_hops": self.traverse_hops,
            "required_read_depth": self.required_read_depth,
            "max_read_depth": self.max_read_depth,
            "negated_relations": sorted(self.negated_relations),
            "materialised": [{"name": m.name, "rule": m.rule, "expr": m.expr} for m in self.materialised],
            "untranslatable": [
                {"rule": f.rule, "leaf": f.leaf, "reason": f.reason, "replaced_with": f.replaced_with}
                for f in self.foldings
            ],
            "omitted_permits": self.omitted_permits,
            "depth_findings": [{"code": f.code, "message": f.message} for f in self.findings],
            "I6_proof": None if self.i6 is None else self.i6.status.value,
        }

    def write(self, out_dir: Path) -> None:
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, text in self.files().items():
            (out_dir / name).write_text(text)


def negated_relations(permits: dict[tuple[str, str], Expr]) -> frozenset[str]:
    """Relations read under `!` anywhere (a traverse target counts)."""
    out: set[str] = set()
    for body in permits.values():
        for leaf, neg in leaves(body):
            if neg and isinstance(leaf, Rel | Ttu | Mat):
                out.add(leaf.name if isinstance(leaf, Mat) else leaf.relation)
    return frozenset(out)


def relation_polarity(
    permits: dict[tuple[str, str], Expr], enc: Encoding
) -> dict[tuple[str, str], frozenset[bool]]:
    """Namespace-qualified polarity of every relation the model reads. A traverse reads its
    `via` relation in the resource namespace and its target relation in the target namespace."""
    pol: dict[tuple[str, str], set[bool]] = defaultdict(set)
    for (ns, _), body in permits.items():
        for leaf, neg in leaves(body):
            if isinstance(leaf, Rel):
                pol[(ns, leaf.relation)].add(neg)
            elif isinstance(leaf, Mat):
                pol[(ns, leaf.name)].add(neg)
            elif isinstance(leaf, Ttu):
                pol[(ns, leaf.via)].add(neg)
                target = enc.traversals.get(ns, {}).get(leaf.via)
                if target is not None:
                    pol[(target, leaf.relation)].add(neg)
    return {k: frozenset(v) for k, v in pol.items()}


def traverse_hops(permits: dict[tuple[str, str], Expr]) -> int:
    return int(any(isinstance(leaf, Ttu) for body in permits.values() for leaf, _ in leaves(body)))


def build_permits(
    rules: list[Rule], enc: Encoding
) -> tuple[dict[tuple[str, str], Expr], dict[tuple[str, str], list[str]]]:
    permits: dict[tuple[str, str], Expr] = {}
    sources: dict[tuple[str, str], list[str]] = {}
    for ns in enc.namespaces:
        for act in enc.actions[ns]:
            app = [r for r in rules if (ns, act) in r.scope]
            pos = any_of([r.condition for r in app if r.effect == "permit"])
            neg = any_of([r.condition for r in app if r.effect == "forbid"])
            body = simplify(And(pos, Not(neg)))
            if body == TRUE:
                raise TranslationError(f"{ns}.{act} folds to true: refusing to emit an unconditional permit")
            permits[(ns, act)] = body
            sources[(ns, act)] = [r.id for r in app]
    return permits, sources


def _materialise(
    tc: Toolchain, mats: list[Mat], entities_path: Path, entities: list[dict[str, Any]], enc: Encoding
) -> list[KetoTuple]:
    principals = [str(e["uid"]["id"]) for e in entities if e["uid"]["type"] == enc.principal_type]
    objects = [
        (str(e["uid"]["type"]), str(e["uid"]["id"])) for e in entities if e["uid"]["type"] in enc.actions
    ]
    out: list[KetoTuple] = []
    with tempfile.TemporaryDirectory(prefix="authztools-keto-") as d:
        for m in mats:
            pf = Path(d) / f"{m.name}.cedar"
            pf.write_text(f"permit (principal, action, resource) when {{ {m.expr} }};\n")
            for u in principals:
                for typ, oid in objects:
                    act = enc.actions[typ][0]
                    r = tc.cedar.authorize(
                        pf, entities_path, f"{enc.principal_type}::{json.dumps(u)}",
                        f"Action::{json.dumps(act)}", f"{typ}::{json.dumps(oid)}",
                    )  # fmt: skip
                    if r.decision is Decision.ERROR or r.evaluation_errors:
                        raise TranslationError(
                            f"cannot materialise {m.rule} `{m.expr}` for {u}, {typ}:{oid}: "
                            + "; ".join(r.evaluation_errors or [d.message for d in r.diagnostics])
                        )
                    if r.decision is Decision.ALLOW:
                        out.append(KetoTuple(typ, oid, m.name, subject_id=u))
    return out


def _model_schema(schema: dict[str, Any], enc: Encoding, mats: list[Mat]) -> dict[str, Any]:
    out = json.loads(json.dumps(schema))
    types = cast("dict[str, Any]", out[""]["entityTypes"])
    for ns in enc.namespaces:
        attrs = cast("dict[str, Any]", types[ns]["shape"]["attributes"])
        for m in mats:
            attrs[m.name] = {"type": "Entity", "name": "Userset"}
    return out


def prove_i6(tc: Toolchain, t: KetoTranslation, source_policies: Path) -> I6Result:
    """SymCC: Keto model + materialisation assumptions => source, per request environment."""
    failing: list[tuple[tuple[str, str, str], ProofStatus]] = []
    with tempfile.TemporaryDirectory(prefix="authztools-keto-") as d:
        files = t.files()
        schema = Path(d) / "model.cedarschema.json"
        schema.write_text(files["model.cedarschema.json"])
        model = Path(d) / "model.cedar"
        model.write_text(files["keto_model_plus_assumptions.cedar"])
        envs = [
            (t.encoding.principal_type, f"Action::{json.dumps(a)}", ns)
            for ns in t.encoding.namespaces
            for a in t.encoding.actions[ns]
        ]
        for env in envs:
            r = tc.cedar.implies(env, schema, model, source_policies)
            if r.status is not ProofStatus.PROVED:
                failing.append((env, r.status))
    statuses = {s for _, s in failing}
    status = (
        ProofStatus.PROVED
        if not failing
        else ProofStatus.REFUTED
        if statuses == {ProofStatus.REFUTED}
        else ProofStatus.ERROR
    )
    return I6Result(status=status, failing=tuple(failing))


def translate(
    tc: Toolchain, schema: Path, policies: Path, entities: Path, *, prove: bool = True
) -> KetoTranslation:
    """Translate, check depth safety, and (by default) prove I6.

    Raises `TranslationError` if the result would be unsafe for Keto.
    """
    schema_json = tc.cedar.translate_schema(schema)
    enc = from_schema_json(schema_json)
    rules, mats, foldings = read_rules(tc.cedar.translate_policy(policies), enc)
    permits, sources = build_permits(rules, enc)

    used = {leaf.name for body in permits.values() for leaf, _ in leaves(body) if isinstance(leaf, Mat)}
    mats = [m for m in mats if m.name in used]
    clash = {m.name for m in mats} & {r for rs in enc.relations.values() for r in rs}
    if clash:
        raise TranslationError(f"materialised relation names clash with schema relations: {sorted(clash)}")

    negated = negated_relations(permits)
    ents = cast("list[dict[str, Any]]", json.loads(entities.read_text()))
    tuples = flatten(from_entities(ents, enc), negated)
    tuples = sorted({*tuples, *_materialise(tc, mats, entities, ents, enc)}, key=KetoTuple.sort_key)

    hops = traverse_hops(permits)
    chain = depth.longest_subject_set_chain(tuples)
    result = KetoTranslation(
        encoding=enc,
        permits=permits,
        sources=sources,
        tuples=tuples,
        negated_relations=negated,
        materialised=mats,
        foldings=foldings,
        chain_edges=chain,
        traverse_hops=hops,
        max_read_depth=depth.configured_read_depth(chain, hops),
        model_schema=_model_schema(schema_json, enc, mats),
        polarity=relation_polarity(permits, enc),
    )
    result.findings = depth.check(tuples, negated, result.max_read_depth, hops)
    if result.findings:
        raise TranslationError("depth safety: " + "; ".join(f.message for f in result.findings))
    if prove:
        result.i6 = prove_i6(tc, result, policies)
    return result

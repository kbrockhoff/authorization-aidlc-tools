"""`authztools report`: verify, translate and write the audit report bundle.

Configuration (paths relative to the file):

```yaml
schema: schema.cedarschema
policies: policies.cedar
entities: entities.json
invariants: invariants.yaml
hygiene: true
effective_access: true              # principal x resource x action summary (one Cedar call per request)
targets:
  aws-agentcore: {kind: agentcore, config: agentcore.yaml}
  gcp-agent-gateway:
    kind: google
    config: google.yaml
    required_assurance: proof        # default; exhaustive soundness then shows as a shortfall
acknowledged: [A2.sales]            # untranslatable rules accepted as gaps (any target)
compliance: soc2.yaml               # optional mapping (role compliance-mapping)
```

Bundle (docs/design/audit-report.md §3): report.json, report.md,
report.html, findings.sarif, plans/<target>/, evidence/{inputs,proofs,counterexamples}/.
"""

from __future__ import annotations

import datetime as dt
import json
import shutil
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, cast

import yaml

from authztools.ir.policy import read_policies
from authztools.lint.cedar import LintConfig, SessionTags, session_tags
from authztools.lint.cedar import lint as lint_cedar
from authztools.report import attest, render
from authztools.report.attest import Signing
from authztools.report.build import (
    RESULT,
    ReportBuilder,
    effective_access,
    load_mapping,
    safe_id,
    sha256_file,
)
from authztools.toolchain import ProofStatus, Toolchain
from authztools.translate.agentcore.translator import AgentCoreTranslation
from authztools.translate.agentcore.translator import tools as agentcore_tools
from authztools.translate.agentcore.translator import translate as translate_agentcore
from authztools.translate.google.translator import GooglePlan, uap_allows
from authztools.translate.google.translator import translate as translate_google
from authztools.translate.keto import TranslationError as KetoTranslationError
from authztools.translate.keto import translate as translate_keto
from authztools.translate.keto.evaluate import Evaluator as KetoEvaluator
from authztools.translate.keto.safety import ACCEPTABLE as KETO_ACCEPTABLE
from authztools.translate.keto.safety import check_config as keto_check_config
from authztools.translate.keto.translator import KetoTranslation
from authztools.translate.lakeformation.emit import PATHS as LF_PATHS
from authztools.translate.lakeformation.translator import (
    MODEL_AND_BINDINGS,
    AccountState,
    LakeFormationPlan,
    session_tag_assumption,
    uid,
)
from authztools.translate.lakeformation.translator import translate as translate_lakeformation
from authztools.translate.lakehouse.account import load_account as load_lh_account
from authztools.translate.lakehouse.config import LakehouseError
from authztools.translate.lakehouse.reconciler import ReconcilerProof, check_desired
from authztools.translate.lakehouse.translator import ENVELOPE as LH_ENVELOPE
from authztools.translate.lakehouse.translator import MODEL_AND_BINDINGS as LH_MODEL_AND_BINDINGS
from authztools.translate.lakehouse.translator import RECONCILER as LH_RECONCILER
from authztools.translate.lakehouse.translator import LakehousePlan, tfvars_path
from authztools.translate.lakehouse.translator import translate as translate_lakehouse
from authztools.verify import bounded, evidence, unbounded
from authztools.verify.counterexample import Replay, record
from authztools.verify.hygiene import hygiene
from authztools.verify.invariants import load as load_invariants
from authztools.verify.invariants import verify

ENGINE = "cedar-policy-cli (SymCC) + cvc5"
KINDS = ("agentcore", "google", "keto", "lakeformation", "lakehouse-abac")


class ReportError(ValueError):
    pass


@dataclass(frozen=True)
class TargetSpec:
    id: str
    kind: str
    config: Path
    required_assurance: str = "proof"
    account_state: Path | None = None  # lakeformation: account facts outside the plan
    accept: tuple[str, ...] = ()  # keto: deployment findings accepted (KETO_ACCEPTABLE only)
    desired: Path | None = None  # lakehouse-abac: the module-rendered desired.json (ngl.10)


@dataclass(frozen=True)
class TemporalSpec:
    """Dogwood trace properties (`temporal:`): policies, a bounded.yaml, the required assurance."""

    policies: Path
    properties: Path
    required_assurance: str = "tested"  # design §5.3 default for trace-property


@dataclass(frozen=True)
class ReportConfig:
    path: Path
    schema: Path
    policies: Path
    entities: Path
    invariants: Path
    hygiene: bool = True
    effective_access: bool = True
    targets: tuple[TargetSpec, ...] = ()
    acknowledged: frozenset[str] = frozenset()
    compliance: Path | None = None
    temporal: TemporalSpec | None = None
    lint: LintConfig = field(default_factory=LintConfig)
    # session-tag declarations of the other Lake Formation / lakehouse targets (lint runs once per target)
    lint_sessions: tuple[SessionTags, ...] = ()
    signing: Signing = field(default_factory=Signing)
    extra: dict[str, Any] = field(default_factory=dict[str, Any])


def load_config(path: Path) -> ReportConfig:
    d = cast("dict[str, Any]", yaml.safe_load(path.read_text()) or {})
    base = path.parent

    def p(key: str) -> Path:
        if key not in d:
            raise ReportError(f"{path}: `{key}` is required")
        return base / str(d[key])

    targets: list[TargetSpec] = []
    for tid, spec in cast("dict[str, dict[str, Any]]", d.get("targets") or {}).items():
        kind = str(spec.get("kind"))
        if kind not in KINDS:
            raise ReportError(f"target {tid}: kind must be one of {', '.join(KINDS)}")
        if "config" not in spec:
            raise ReportError(
                f"target {tid}: `config` is required" + (" (the deployed keto.yml)" if kind == "keto" else "")
            )
        if "account_state" in spec and kind not in ("lakeformation", "lakehouse-abac"):
            raise ReportError(
                f"target {tid}: account_state applies to lakeformation and lakehouse-abac targets only"
            )
        if "desired" in spec and kind != "lakehouse-abac":
            raise ReportError(f"target {tid}: desired applies to lakehouse-abac targets only")
        accept = tuple(str(x) for x in cast("list[object]", spec.get("accept") or []))
        if accept and kind != "keto":
            raise ReportError(f"target {tid}: accept applies to keto targets only")
        if set(accept) - KETO_ACCEPTABLE:
            raise ReportError(
                f"target {tid}: cannot accept {sorted(set(accept) - KETO_ACCEPTABLE)}; "
                f"acceptable: {sorted(KETO_ACCEPTABLE)}"
            )
        acct = base / str(spec["account_state"]) if spec.get("account_state") else None
        targets.append(
            TargetSpec(
                tid,
                kind,
                base / str(spec["config"]),
                str(spec.get("required_assurance", "proof")),
                acct,
                accept,
                base / str(spec["desired"]) if spec.get("desired") else None,
            )
        )
    if sum(t.kind == "keto" for t in targets) > 1:
        raise ReportError("at most one keto target per report")
    return ReportConfig(
        path=path,
        schema=p("schema"),
        policies=p("policies"),
        entities=p("entities"),
        invariants=p("invariants"),
        hygiene=bool(d.get("hygiene", True)),
        effective_access=bool(d.get("effective_access", True)),
        targets=tuple(targets),
        acknowledged=frozenset(str(x) for x in cast("list[object]", d.get("acknowledged", []))),
        compliance=(base / str(d["compliance"])) if d.get("compliance") else None,
        lint=_lint_config(path, cast("dict[str, Any]", d.get("lint") or {}), targets),
        lint_sessions=_sessions(targets)[1:],
        signing=_signing(base, cast("dict[str, Any]", d.get("signing") or {})),
        temporal=_temporal_spec(base, cast("dict[str, Any] | None", d.get("temporal"))),
    )


def _temporal_spec(base: Path, d: dict[str, Any] | None) -> TemporalSpec | None:
    if d is None:
        return None
    return TemporalSpec(
        base / str(d["policies"]), base / str(d["properties"]), str(d.get("required_assurance", "tested"))
    )


def _signing(base: Path, d: dict[str, Any]) -> Signing:
    """`signing: {key: FILE-or-KMS-URI}` or, keyless, `{identity: ..., issuer: ...}` for verification."""
    key = d.get("key")
    if key is not None and "://" not in str(key):
        key = str(base / str(key))  # a key file, relative to the config; KMS URIs pass through
    return Signing(
        key=None if key is None else str(key),
        identity=None if d.get("identity") is None else str(d["identity"]),
        issuer=None if d.get("issuer") is None else str(d["issuer"]),
    )


def _lint_config(path: Path, d: dict[str, Any], targets: list[TargetSpec]) -> LintConfig:
    """`lint: {ranks: {attr: [lo, hi]}, tool_group: G}`. The tool group
    defaults to the AgentCore target's `tool_group`."""
    ranks: dict[str, tuple[int, int]] = {}
    for attr, rng in cast("dict[str, Any]", d.get("ranks") or {}).items():
        r = cast("list[Any]", rng) if isinstance(rng, list) else []
        if len(r) != 2 or not all(isinstance(x, int) and not isinstance(x, bool) for x in r) or r[0] > r[1]:
            raise ReportError(f"{path}: lint.ranks.{attr} must be [low, high] integers")
        ranks[str(attr)] = (int(r[0]), int(r[1]))
    group = d.get("tool_group")
    if group is None:
        for t in targets:
            if t.kind == "agentcore":
                group = cast("dict[str, Any]", yaml.safe_load(t.config.read_text()) or {}).get("tool_group")
                break
    sessions = _sessions(targets)  # L8-L10: the first session-tag target here, the others in lint_sessions
    session = sessions[0] if sessions else None
    return LintConfig(ranks=ranks, tool_group=None if group is None else str(group), session=session)


def _sessions(targets: Sequence[TargetSpec]) -> tuple[SessionTags, ...]:
    """The session-tag declarations of every Lake Formation and lakehouse target that has one."""
    out: list[SessionTags] = []
    for t in targets:
        if t.kind in ("lakeformation", "lakehouse-abac"):
            s = session_tags(t.config.read_text())
            if s is not None and s not in out:
                out.append(s)
    return tuple(out)


def _now() -> str:
    return dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _copy_inputs(b: ReportBuilder, out: Path) -> None:
    dest = out / "evidence" / "inputs"
    dest.mkdir(parents=True, exist_ok=True)
    for item in b.inputs.values():
        src = (b.bundle / item["path"]) if (b.bundle / item["path"]).is_file() else (b.base / item["path"])
        if src.is_file():
            shutil.copyfile(src, dest / f"{item['sha256'][:12]}-{src.name}")


def generate(
    tc: Toolchain, cfg: ReportConfig, out: Path, *, profile: str = "dev", command: list[str] | None = None
) -> dict[str, Any]:
    if profile not in ("dev", "release"):
        raise ReportError(f"unknown profile {profile!r}")
    if profile == "release":
        try:
            attest.check_can_sign(cfg.signing)
        except attest.AttestationError as e:
            raise ReportError(str(e)) from e
    out.mkdir(parents=True, exist_ok=True)
    b = ReportBuilder(
        base=Path.cwd(),
        bundle=out,
        command=command or ["authztools", "report", "--config", str(cfg.path)],
        profile=profile,
        started_at=_now(),
    )
    b.add_toolchain(t for t in tc.info() if t.name != "cosign")  # cosign signs the report; it is not evidence
    b.add_input(cfg.policies, "source-policy")
    b.add_input(cfg.schema, "source-schema")
    b.add_input(cfg.entities, "entity-snapshot")
    b.add_input(cfg.invariants, "invariants")
    _base_assumptions(b)
    _lint(tc, b, cfg)
    _verify(tc, b, cfg, out)
    if cfg.temporal is not None:
        _temporal(tc, b, cfg.temporal, out)
    if cfg.hygiene:
        _hygiene(tc, b, cfg)
    schema_json = tc.cedar.translate_schema(cfg.schema)
    rules = read_policies(tc.cedar.translate_policy(cfg.policies))
    plans = _targets(tc, b, cfg, out, rules, schema_json)
    if cfg.effective_access:
        b.effective = effective_access(
            tc, schema_json, cfg.policies, cfg.entities, _enforced_on(plans), b.base
        )
    else:
        b.effective = {"basis": "not computed (effective_access: false)", "principals": []}
    if cfg.compliance is not None:
        rel = b.add_input(cfg.compliance, "compliance-mapping")
        b.compliance = {"path": rel, "mapping": load_mapping(cfg.compliance)}
    b.finished_at = _now()
    report = b.build()
    _copy_inputs(b, out)
    (out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    (out / "report.md").write_text(render.markdown(report))
    (out / "report.html").write_text(render.html_report(report))
    (out / "findings.sarif").write_text(json.dumps(render.sarif(report), indent=2, ensure_ascii=False) + "\n")
    if profile == "release":  # the release profile signs; dev never does (design §9)
        try:
            attest.sign(tc, report, out, cfg.signing)
        except attest.AttestationError as e:
            raise ReportError(str(e)) from e
    else:
        (out / attest.ATTESTATION).unlink(missing_ok=True)  # never leave a stale signature behind
    return report


def _base_assumptions(b: ReportBuilder) -> None:
    b.add_assumption(
        "T-CEDAR",
        "language-semantics",
        "Cedar semantics as implemented by the pinned cedar-policy-cli; "
        "SymCC is proved sound and complete against Cedar's Lean model",
        "validated",
        reference="cedar-spec Lean proofs of SymCC",
    )
    b.add_assumption(
        "T-SOLVER",
        "solver",
        "cvc5 verdicts are trusted; SymCC emits no proof certificates. "
        "Refutations are confirmed by the concrete evaluator before they are reported",
        "partially-validated",
        method="counterexamples re-evaluated with cedar authorize",
    )


def _lint(tc: Toolchain, b: ReportBuilder, cfg: ReportConfig) -> None:
    roles = {cfg.policies: "source-policy", cfg.schema: "source-schema", cfg.entities: "entity-snapshot"}
    failed: set[str] = set()
    seen: set[tuple[object, ...]] = set()
    for lc in (cfg.lint, *(replace(cfg.lint, session=s) for s in cfg.lint_sessions)):
        _lint_run(tc, b, cfg, lc, roles, failed, seen)
    _lint_assumptions(b, cfg, failed)


def _lint_run(
    tc: Toolchain,
    b: ReportBuilder,
    cfg: ReportConfig,
    lc: LintConfig,
    roles: dict[Path, str],
    failed: set[str],
    seen: set[tuple[object, ...]],
) -> None:
    """One lint pass (one session-tag target); a finding several passes report is added once."""
    lakehouse = lc.session is not None and lc.session.lakehouse is not None
    for loc in lint_cedar(tc, cfg.schema, cfg.policies, cfg.entities, lc):
        f = loc.finding
        key = (f.code, f.subject, f.message, loc.path, loc.line)
        if key in seen:
            continue
        seen.add(key)
        if f.code == "L8" and lakehouse and f.subject in cfg.acknowledged:
            # the lakehouse target folds a rule over an undeclared attribute closed (untranslatable,
            # acknowledged): no grant depends on the attribute, so a user-set tag cannot widen access
            f = replace(f, severity="warning", message=f.message + " (acknowledged: folded closed by the "
                        "lakehouse target, which grants nothing that depends on it)")  # fmt: skip
        if f.severity == "error":
            failed.add(f.code)
        where: dict[str, Any] = {"path": b.add_input(loc.path, roles[loc.path])}
        if loc.line is not None:
            where["start_line"] = loc.line
        if loc.end_line is not None:
            where["end_line"] = loc.end_line
        subject = f"{f.subject}: " if f.subject else ""
        b.add_finding(f.code, f.severity, subject + f.message, location=where, hole_class=f.hole_class)


def _lint_assumptions(b: ReportBuilder, cfg: ReportConfig, failed: set[str]) -> None:
    if cfg.lint.ranks:
        attrs = ", ".join(f"{a} {lo}..{hi}" for a, (lo, hi) in sorted(cfg.lint.ranks.items()))
        b.add_assumption(
            "T-RANK",
            "encoding",
            f"Rank attributes ({attrs}) stay in range, enforced by lint L2/L4; "
            "proofs quantify over all Long values.",
            "unvalidated" if failed & {"L0", "L2", "L4"} else "validated",
            method="lint L2/L4 on every run",
        )
    if cfg.lint.tool_group:
        b.add_assumption(
            "T-OPENSET",
            "encoding",
            f"Invariants over the tool group {cfg.lint.tool_group!r} cover tools added later through "
            "sentinel tool actions, together with lint L3 (permits name tools literally).",
            "unvalidated" if failed & {"L0", "L3"} else "validated",
            method="lint L3 on every run",
        )


def _temporal(tc: Toolchain, b: ReportBuilder, spec: TemporalSpec, out: Path) -> None:
    """Dogwood trace properties: unbounded proof (window abstraction), else bounded with replay."""
    b.add_input(spec.policies, "source-temporal-policy")
    b.add_input(spec.properties, "invariants")
    try:
        tcfg = bounded.load_config(spec.properties)
        rules = bounded.load(spec.policies)
    except bounded.BoundedError as e:
        raise ReportError(f"temporal: outside the bounded-trace profile: {e}") from e
    if tcfg.replay is not None:
        b.add_input(tcfg.replay.policies, "source-temporal-policy")
    b.add_assumption(
        "T-DW-SESSION",
        "temporal",
        "Temporal history is one session: AgentCore scopes it to a caller-chosen session id, so a new "
        "session starts with empty history (DW-SESSION-1); trace properties hold per session",
        "validated",
        method="dogwood replay trace t2_rate_new_session",
    )
    b.add_assumption(
        "T-DW-TIME",
        "temporal",
        "Event timestamps within a session never decrease (dogwood replay accepts decreasing ones)",
        "unvalidated",
    )
    b.add_assumption(
        "T-DW-SEM",
        "language-semantics",
        "The trace encoding matches Dogwood's reference evaluator: inclusive windows, per-event timepoints, "
        "denied requests counted",
        "partially-validated",
        method="agreement with dogwood replay on the spike traces and seeded random boundary traces (tests)",
    )
    for p in tcfg.properties:
        try:
            r = unbounded.check_property(
                tc, rules, p, tcfg.k, tcfg.replay, proved_text=spec.policies.read_text()
            )
        except bounded.BoundedError as e:
            raise ReportError(f"temporal property {p.id}: {e}") from e
        cxs: list[dict[str, Any]] = []
        result = {"proved": "holds", "refuted": "violated"}.get(r.status, "unknown")
        if r.status == "refuted" and not r.confirmed:
            result = "unknown"  # a refutation of the abstraction only is not a counterexample
        if r.status == "refuted" and r.confirmed and tcfg.replay is not None:
            cxs.append(_trace_counterexample(b, out, p, r, tcfg.replay, rules))
        level, domain = ("proof", None) if r.scope == "unbounded" else ("tested", {
            "description": f"every session trace of at most {r.k} events, decided symbolically",
            "size": r.k,
        })  # fmt: skip
        method = "window-aggregate abstraction" if r.scope == "unbounded" else f"bounded encoding, k = {r.k}"
        b.add_property(
            f"TP.{p.id}",
            f"{p.kind} property {p.id} of {p.action}",
            "trace-property",
            result,
            level,
            spec.required_assurance,
            ["T-DW-SESSION", "T-DW-TIME", "T-DW-SEM", "T-SOLVER"],
            [{"method": "smt-encoding", "engine": f"authztools {method} + cvc5", "queries": r.queries,
              "solver_seconds": round(r.seconds, 3)}],
            domain=domain,
            counterexamples=cxs or None,
            statement=_trace_statement(p, r),
            shortfall_reason=None if level == "proof" else
            "The window abstraction could not decide this property; the result covers bounded traces only.",
        )  # fmt: skip
        if result == "violated":
            msg = f"{p.id} is violated (confirmed by dogwood replay)"
            b.add_finding("verify/trace-property-violated", "error", msg, property=f"TP.{p.id}")


def _trace_statement(p: bounded.Property, r: unbounded.TraceResult) -> str:
    scope = (
        "every session trace" if r.scope == "unbounded" else f"every session trace of at most {r.k} events"
    )
    what = {
        "rate": f"at most {p.max} allowed requests in any {p.window} s",
        "budget": f"allowed {p.field} totals at most {p.max} in any {p.window} s",
        "prerequisite": f"each allowed request follows a {(p.requires or ('', ''))[1]} of "
        f"{(p.requires or ('', ''))[0]} within {p.window} s",
    }[p.kind]
    note = "" if r.status != "refuted" or r.confirmed else " Refuted in the abstraction only (not confirmed)."
    return f"{what}; checked for {scope}.{note}"


def _trace_counterexample(
    b: ReportBuilder,
    out: Path,
    p: bounded.Property,
    r: unbounded.TraceResult,
    setup: bounded.ReplaySetup,
    rules: list[Any],
) -> dict[str, Any]:
    cx_id = safe_id(f"cx-TP.{p.id}-1")
    log = out / "evidence" / "counterexamples" / f"{cx_id}.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    fields = bounded.action_fields(rules, [p])
    log.write_text(bounded.to_log(r.trace, setup, fields))
    b.add_proof_artifact(cx_id, "replay-trace", log, f"TP.{p.id}")
    reqs = [e for e in r.trace if e.kind == "request"]
    last = reqs[-1] if reqs else r.trace[-1]
    rel = log.relative_to(out).as_posix()
    return {
        "id": cx_id,
        "kind": "wrongly-allowed",
        "request": {
            "principal": setup.uid("principal"),
            "action": last.action,
            "resource": setup.uid("resource"),
        },
        "history": [
            {"timestamp": e.time, "event": line}
            for e, line in zip(r.trace, bounded.to_log(r.trace, setup, fields).splitlines(), strict=True)
        ],
        "expected": "deny",
        "actual": "allow",
        "reproduce": f"dogwood replay --policy-schema {setup.schema} --trace {rel} {setup.policies}",
        "artifact": cx_id,
    }


def _verify(tc: Toolchain, b: ReportBuilder, cfg: ReportConfig, out: Path) -> None:
    invariants = load_invariants(cfg.invariants)
    for inv in invariants:
        for c in inv.checks:
            if c.envelope is not None:
                b.add_input(c.envelope, "invariants")
    proofs = out / "evidence" / "proofs"
    for r in verify(tc, cfg.schema, cfg.policies, cfg.entities, invariants, workdir=proofs):
        cxs: list[dict[str, Any]] = []
        for o in r.outcomes:
            if o.counterexample and o.replay:
                path = evidence.write(out, o.counterexample, o.replay)
                cxs.append(o.counterexample)
                b.add_proof_artifact(o.counterexample["id"], "counterexample", path, r.invariant.id)
        b.add_property(
            r.invariant.id,
            r.invariant.title,
            "declared-requirement" if r.invariant.id.startswith("R") else "invariant",
            RESULT[r.status],
            "proof",
            "proof",
            ["T-CEDAR", "T-SOLVER"],
            [{"method": "symcc", "engine": ENGINE, "queries": r.queries, "solver_seconds": r.seconds}],
            counterexamples=cxs,
            statement=r.note,
        )
        if r.status is not ProofStatus.PROVED:
            b.add_finding(
                f"verify/property-{RESULT[r.status]}",
                "error",
                f"{r.invariant.id} ({r.invariant.title}) is {RESULT[r.status]}",
                property=r.invariant.id,
            )
    for f in sorted(proofs.glob("*.tpe.cedar")):
        b.add_proof_artifact(safe_id(f"pa-{f.stem}"), "derived-policy", f, f.name.split(".")[0])


def _hygiene(tc: Toolchain, b: ReportBuilder, cfg: ReportConfig) -> None:
    hs = hygiene(tc, cfg.schema, cfg.policies)
    bad = [h for h in hs if h.dead or h.may_error]
    result = "error" if any(h.errors for h in hs) else ("violated" if bad else "holds")
    b.add_property(
        "H1",
        "No dead rules and no rule that may error",
        "policy-hygiene",
        result,
        "proof",
        "proof",
        ["T-CEDAR", "T-SOLVER"],
        [{"method": "symcc", "engine": ENGINE}],
        statement=f"Checked for each of the {len(hs)} source rules.",
    )
    levels = {"redundant": "note", "dead": "warning", "may_error": "error", "error": "error"}
    for h in hs:
        for flag in h.flags:
            b.add_finding(
                f"hygiene/{flag.replace('_', '-')}",
                levels[flag],
                f"rule {h.rule} ({h.effect}) is {flag.replace('_', ' ')}",
                property="H1",
            )


@dataclass
class _Plans:
    """Each target's translation, by target id (several targets of one kind are allowed)."""

    ac: list[tuple[str, AgentCoreTranslation]] = field(default_factory=list[tuple[str, AgentCoreTranslation]])
    gp: list[tuple[str, GooglePlan]] = field(default_factory=list[tuple[str, GooglePlan]])
    lf: list[tuple[str, LakeFormationPlan]] = field(default_factory=list[tuple[str, LakeFormationPlan]])
    kt: list[tuple[str, KetoTranslation]] = field(default_factory=list[tuple[str, KetoTranslation]])
    lh: list[tuple[str, LakehousePlan]] = field(default_factory=list[tuple[str, LakehousePlan]])


def _targets(
    tc: Toolchain,
    b: ReportBuilder,
    cfg: ReportConfig,
    out: Path,
    rules: list[Any],
    schema_json: dict[str, Any],
) -> _Plans:
    agent_rules: set[str] = set()
    plans = _Plans()
    for t in cfg.targets:
        b.add_input(t.config, "platform-model", target=t.id)
        if t.kind == "lakeformation":
            acct = None
            if t.account_state is not None:
                b.add_input(t.account_state, "platform-model", target=t.id)
                acct = AccountState.load(t.account_state.read_text())
            lf = translate_lakeformation(
                tc, cfg.schema, cfg.policies, cfg.entities, t.config.read_text(), account=acct
            )
            _lakeformation(b, t, lf, cfg, out, rules)
            plans.lf.append((t.id, lf))
        elif t.kind == "lakehouse-abac":
            try:
                account = load_lh_account(t.account_state.read_text()) if t.account_state else None
                lh = translate_lakehouse(
                    tc, cfg.schema, cfg.policies, cfg.entities, t.config.read_text(), account=account
                )
            except LakehouseError as e:
                raise ReportError(f"target {t.id}: lakehouse translation refused: {e}") from e
            _lakehouse(b, t, lh, cfg, out, rules)
            plans.lh.append((t.id, lh))
        elif t.kind == "agentcore":
            ac = translate_agentcore(tc, cfg.schema, cfg.policies, t.config.read_text())
            _agentcore(b, t, ac, cfg, out, rules, schema_json)
            agent_rules |= set(ac.agent_tools)
            plans.ac.append((t.id, ac))
        elif t.kind == "keto":
            try:
                kt = translate_keto(tc, cfg.schema, cfg.policies, cfg.entities)
            except KetoTranslationError as e:
                raise ReportError(f"target {t.id}: Keto translation refused: {e}") from e
            _keto(b, t, kt, cfg, out, rules)
            plans.kt.append((t.id, kt))
        else:
            gp = translate_google(tc, cfg.schema, cfg.policies, cfg.entities, t.config.read_text())
            _google(b, t, gp, cfg, out, rules)
            agent_rules |= {e["rule"] for e in gp.report}
            plans.gp.append((t.id, gp))
    b.add_source_rules(rules, cfg.policies, agent_rules)
    return plans


def _enforced_on(plans: _Plans) -> Any:
    """Which targets would allow a principal's granted actions (each target by its own plan)."""
    ketos = [(tid, kt, KetoEvaluator(kt)) for tid, kt in plans.kt]

    def on(principal: str, resource: str, rtype: str, actions: list[str]) -> list[str]:
        out: list[str] = []
        ptype, praw = principal.split("::", 1)
        if ketos or plans.lf or plans.lh:  # catalog and relation targets: uids with JSON ids
            pid, rid = (json.loads(u.split("::", 1)[1]) for u in (principal, resource))
        else:
            pid = rid = None
        for tid, kt, keto in ketos:
            if ptype == kt.encoding.principal_type and any(
                keto.allows(str(pid), a, rtype, str(rid)) for a in actions
            ):
                out.append(tid)
        for tid, plan in [*plans.lf, *plans.lh]:
            if any((pid, a, rtype, rid) in plan.allowed for a in actions):
                out.append(tid)
        for tid, ac in plans.ac:
            if any(a in r.tools for r in ac.rules if r.effect == "permit" for a in actions):
                out.append(tid)
        for tid, gp in plans.gp:
            gid = praw.strip('"')
            classes = gp.config.classes if gp.config.mode == "role-class" else ()
            route = {m: k.identity for k in classes for m in k.members}
            ident = route.get(gid, gp.config.default_identity)
            if any(uap_allows(gp, ident, a.removeprefix(gp.config.tool_prefix), set()) for a in actions):
                out.append(tid)
        return out

    return on


def _ack(cfg: ReportConfig, rule: str) -> bool:
    return rule in cfg.acknowledged


def _agentcore(
    b: ReportBuilder,
    t: TargetSpec,
    ac: AgentCoreTranslation,
    cfg: ReportConfig,
    out: Path,
    rules: list[Any],
    schema_json: dict[str, Any],
) -> None:
    plan_dir = out / "plans" / t.id
    ac.write(plan_dir)
    plans = [
        b.add_input(f, "target-plan", target=t.id, derived_from=[cfg.policies])
        for f in sorted(plan_dir.rglob("*"))
        if f.is_file() and f.name != "summary.json"
    ]
    pid = f"I6.{t.id}"
    n_tools = len(agentcore_tools(schema_json, ac.config, sentinels=True))
    b.add_property(
        pid,
        "AgentCore output (plus claim encoding) allows no more than the source",
        "translation-soundness",
        RESULT[ac.i6] if ac.i6 else "not-run",
        "proof",
        t.required_assurance,
        ["T-CEDAR", "T-SOLVER", "T-AC-CLAIMS", "T-AC-DECIMAL", "T-AC-SCHEMA"],
        [{"method": "symcc", "engine": ENGINE, "queries": n_tools}],
        target=t.id,
        statement="For every OAuthUser, tool (including sentinel tools) and input: generated policies + "
        "claim-encoding assumptions allow => the source allows.",
    )
    claims = ", ".join(f"{c.attribute} as {c.kind}" for c in ac.config.claims.values())
    b.add_assumption(
        "T-AC-CLAIMS",
        "data-binding",
        f"The IdP carries user attributes as JWT claims: {claims}",
        "unvalidated",
        target=t.id,
    )
    b.add_assumption(
        "T-AC-SCHEMA",
        "platform-model",
        "The reconstructed AgentCore schema matches the one AgentCore generates from the tool manifests",
        "unvalidated",
        target=t.id,
    )
    b.add_assumption(
        "T-AC-DECIMAL",
        "platform-model",
        "AgentCore rounds JSON number arguments half to even to 4 places "
        "for the policy and passes the unrounded value to the tool; JSON integers arrive as exact Longs",
        "validated",
        target=t.id,
        method="live probe tools/probes/agentcore_numbers.py (weekly in CI)",
    )
    if ac.exact_assumed:
        b.add_assumption(
            "T-AC-EXACT",
            "data-binding",
            f"Parameters {sorted(ac.exact_assumed)} never carry more than 4 decimal places",
            "unvalidated",
            target=t.id,
        )
    untrans: list[dict[str, Any]] = []
    translated = {r.source: r for r in ac.rules}
    for r in ac.rules:
        for f in r.foldings:
            reason = "numeric-comparison" if "rounded" in f.reason else "end-user-attribute"
            untrans.append(
                {
                    "rule": r.source,
                    "reasons": [reason],
                    "handling": "folded-fail-closed",
                    "detail": f"`{f.leaf}`: {f.reason}",
                    "acknowledged": _ack(cfg, r.source),
                }
            )
        for c in r.bound_changes:
            b.add_finding(
                "agentcore/bound-narrowed",
                "note",
                f"{r.source}: `{c.source}` emitted as `{c.emitted}`"
                + (f" (completeness gap: {c.gap})" if c.gap else ""),
                hole_class="8b.11",
                target=t.id,
            )
    for rule, why in ac.skipped:
        untrans.append(
            {
                "rule": rule,
                "reasons": ["end-user-attribute"],
                "handling": "omitted-permit",
                "detail": why,
                "acknowledged": _ack(cfg, rule),
            }
        )
    b.targets[t.id] = {
        "id": t.id,
        "kind": "agentcore",
        "plan": plans,
        "soundness": pid,
        "untranslatable": untrans,
        "drift": {"status": "not-checked"},
    }
    skipped = {rule for rule, _ in ac.skipped}
    for rule in rules:
        if rule.id in translated:
            tr = translated[rule.id]
            rel = "folded-fail-closed" if tr.foldings else ("narrowed" if tr.bound_changes else "exact")
            b.link(rule.id, t.id, rel, [f"plans/{t.id}/policies/{rule.id}.cedar#ac.{rule.id}"])
        elif rule.id in skipped:
            b.link(rule.id, t.id, "untranslatable", [])
        else:
            b.link(rule.id, t.id, "not-applicable", [])


def _google(
    b: ReportBuilder, t: TargetSpec, gp: GooglePlan, cfg: ReportConfig, out: Path, rules: list[Any]
) -> None:
    plan_path = out / "plans" / t.id / "uap-plan.json"
    plan_path.parent.mkdir(parents=True, exist_ok=True)
    plan_path.write_text(json.dumps(gp.to_json(), indent=1) + "\n")
    plan = b.add_input(plan_path, "target-plan", target=t.id, derived_from=[cfg.policies])
    i6 = gp.i6 or {}
    pid = f"I6.{t.id}"
    level = "exhaustive"
    b.add_property(
        pid,
        "Google UAP plan allows no more than the source",
        "translation-soundness",
        "holds" if i6.get("status") == "proved" else "violated" if i6.get("status") == "refuted" else "error",
        level,
        t.required_assurance,
        ["T-G-UAP", "T-G-SNAPSHOT"],
        [
            {
                "method": "enumeration",
                "engine": "authztools UAP model + cedar-policy-cli",
                "total": int(i6.get("requests", 0)),
                "passed": int(i6.get("requests", 0)) - len(i6.get("unsound", [])),
            }
        ],
        target=t.id,
        domain={
            "description": "users x tools (sentinel tools included) of the snapshot",
            "size": int(i6.get("requests", 0)),
            "finite_by": str(cfg.entities),
        },
        shortfall_reason=None
        if t.required_assurance in ("exhaustive", "tested")
        else "No solver encoding of the UAP CEL subset yet (intent OQ #4); "
        "soundness is exhaustive over the snapshot.",
    )
    b.add_assumption(
        "T-G-UAP",
        "platform-model",
        "UAP evaluation at the egress gateway: DRY_RUN enforces nothing; DENY "
        "rules first, then ALLOW; default deny",
        "unvalidated",
        target=t.id,
    )
    b.add_assumption(
        "T-G-SNAPSHOT",
        "finite-domain",
        "Soundness is checked for the users and tools of the entity snapshot only",
        "not-applicable",
        target=t.id,
    )
    for n, tb in enumerate(gp.trust_base(), start=1):
        if tb["kind"] == "data-binding":
            b.add_assumption(f"T-G-BIND-{n}", "data-binding", tb["text"], "unvalidated", target=t.id)
    untrans: list[dict[str, Any]] = []
    for e in gp.report:
        if e["status"] == "untranslatable":
            reason = "tool-argument" if "argument" in e["reason"] else "end-user-attribute"
            untrans.append(
                {
                    "rule": e["rule"],
                    "reasons": [reason],
                    "handling": "omitted-permit",
                    "detail": e["reason"],
                    "effect_on_target": e.get("effect_on_target", ""),
                    "acknowledged": bool(e.get("acknowledged")) or _ack(cfg, e["rule"]),
                }
            )
    b.targets[t.id] = {
        "id": t.id,
        "kind": "google-agent-gateway",
        "plan": [plan],
        "soundness": pid,
        "untranslatable": untrans,
        "drift": {"status": "not-checked"},
    }
    by_rule = {e["rule"]: e for e in gp.report}
    for rule in rules:
        e = by_rule.get(rule.id)
        if e is None:
            b.link(rule.id, t.id, "not-applicable", [])
            continue
        elements = [
            f"plans/{t.id}/uap-plan.json#{safe_id(u.description)}"
            for u in gp.rules
            if rule.id in u.source_rules
        ]
        if e["status"] == "untranslatable":
            b.link(rule.id, t.id, "untranslatable", [])
        elif any(u.effect == "ALLOW" for u in gp.rules if rule.id in u.source_rules):
            b.link(rule.id, t.id, "narrowed", elements, "granted per role class")
        elif e["status"] == "not-granted":
            b.link(rule.id, t.id, "narrowed", [], "no role class whose every member is allowed")
        else:
            b.link(rule.id, t.id, "exact", elements, str(e.get("via", ""))[:200] or None)


_KETO_REASONS = {"reads request context": "request-context"}


def _keto(
    b: ReportBuilder, t: TargetSpec, kt: KetoTranslation, cfg: ReportConfig, out: Path, rules: list[Any]
) -> None:
    """Ory Keto target (authztools-1bp.17): the report's source is the Cedar ReBAC encoding."""
    plan_dir = out / "plans" / t.id
    kt.write(plan_dir)
    plans = [
        b.add_input(plan_dir / name, "target-plan", target=t.id,
                    derived_from=[cfg.entities] if name == "tuples.json" else [cfg.policies])
        for name in sorted(kt.files())
        if name != "summary.json"
    ]  # fmt: skip
    for name in ("keto_model_plus_assumptions.cedar", "model.cedarschema.json"):
        b.add_proof_artifact(
            f"pa-{t.id}-{name.split('.')[0]}", "derived-policy", plan_dir / name, f"I6.{t.id}"
        )
    pid = f"I6.{t.id}"
    i6 = kt.i6.status if kt.i6 is not None else None
    b.add_property(
        pid,
        "Keto configuration (plus materialisation assumptions) allows no more than the source",
        "translation-soundness",
        RESULT[i6] if i6 is not None else "not-run",
        "proof",
        t.required_assurance,
        ["T-CEDAR", "T-SOLVER", f"T-KETO-OPL.{t.id}", f"T-KETO-DEPTH.{t.id}", f"T-KETO-SNAPSHOT.{t.id}"],
        [{"method": "symcc", "engine": ENGINE, "queries": sum(len(a) for a in kt.encoding.actions.values())}],
        target=t.id,
        statement="For every principal, object and action: the Cedar model of the generated OPL and tuples, "
        "with the materialisation assumptions, allows => the source allows.",
    )
    b.add_assumption(
        f"T-KETO-OPL.{t.id}",
        "platform-model",
        "Keto evaluates the generated OPL (includes, one-hop traverse, &&, ||, !) as the Cedar model does",
        "partially-validated",
        target=t.id,
        method="authztools keto diff: a live Keto answers every snapshot request as Cedar does (CI)",
    )
    b.add_assumption(
        f"T-KETO-DEPTH.{t.id}",
        "platform-model",
        f"max_read_depth {kt.max_read_depth} covers the longest access path "
        f"(needs {kt.required_read_depth}); relations read under `!` are flattened to direct tuples",
        "validated",
        target=t.id,
        method="computed from this snapshot; translation refuses when depth safety fails",
    )
    b.add_assumption(
        f"T-KETO-SNAPSHOT.{t.id}",
        "data-binding",
        "Tuples and materialised attribute relations match the current relationships and attributes, "
        "and only authztools writes tuples (ADR-0002 decision 3). A stale materialised forbid fails open",
        "unvalidated",
        target=t.id,
    )
    for f in keto_check_config(t.config.read_text(), kt.required_read_depth):
        accepted = f.code in t.accept
        b.add_finding(
            f"keto/{f.code}",
            "note" if accepted else "error",
            f.message + (" (accepted: a network control restricts the write API)" if accepted else ""),
            target=t.id,
        )
    untrans = [
        {
            "rule": f.rule,
            "reasons": [_KETO_REASONS.get(f.reason, "platform-limit")],
            "handling": "folded-fail-closed",
            "detail": f"`{f.leaf}`: {f.reason}; replaced with {str(f.replaced_with).lower()}",
            "acknowledged": _ack(cfg, f.rule),
        }
        for f in kt.foldings
    ]
    b.targets[t.id] = {
        "id": t.id,
        "kind": "ory-keto",
        "plan": plans,
        "soundness": pid,
        "untranslatable": untrans,
        "drift": {"status": "not-checked"},
    }
    folded = {f.rule for f in kt.foldings}
    translated = {r for ids in kt.sources.values() for r in ids}
    for rule in rules:
        if rule.id in translated:
            rel = "folded-fail-closed" if rule.id in folded else "exact"
            b.link(rule.id, t.id, rel, [f"plans/{t.id}/namespaces.keto.ts"])
        else:
            b.link(rule.id, t.id, "not-applicable", [])


def _lakeformation(
    b: ReportBuilder, t: TargetSpec, lf: LakeFormationPlan, cfg: ReportConfig, out: Path, rules: list[Any]
) -> None:
    plan_dir = out / "plans" / t.id
    lf.write(plan_dir)
    plan = b.add_input(plan_dir / "lf-plan.json", "target-plan", target=t.id, derived_from=[cfg.policies])
    model = b.add_input(plan_dir / "lf_model.cedar", "target-plan", target=t.id, derived_from=[cfg.policies])
    binds = b.add_input(
        plan_dir / "lf_bindings.cedar", "target-plan", target=t.id, derived_from=[cfg.entities]
    )
    emitted = [
        b.add_input(plan_dir / rel, "target-plan", target=t.id, derived_from=[cfg.policies])
        for rel in LF_PATHS
        if (plan_dir / rel).is_file()  # written only for a proved plan
    ]
    b.add_proof_artifact(f"pa-{t.id}-lf-model", "derived-policy", plan_dir / "lf_model.cedar", f"I6.{t.id}")
    b.add_proof_artifact(
        f"pa-{t.id}-lf-bindings", "derived-policy", plan_dir / "lf_bindings.cedar", f"I6.{t.id}"
    )
    pid = f"I6.{t.id}"
    acct_id = f"T-LF-ACCOUNT.{t.id}"
    cxs: list[dict[str, Any]] = []
    for n, (env, m) in enumerate(lf.i6_counterexamples, start=1):
        rec = record(f"cx-{pid}-{n}", m)
        replay = Replay("implies", env, cfg.schema, (plan_dir / MODEL_AND_BINDINGS, cfg.policies))
        b.add_proof_artifact(rec["id"], "counterexample", evidence.write(out, rec, replay), pid)
        cxs.append(rec)
    b.add_property(
        pid,
        "Lake Formation plan allows no more than the source (all attribute values, under bindings)",
        "translation-soundness",
        RESULT[lf.i6] if lf.i6 else "not-run",
        "proof",
        t.required_assurance,
        ["T-CEDAR", "T-SOLVER", f"T-LF.{t.id}", f"T-LFBIND.{t.id}", acct_id]
        + ([f"T-LF-SESSION.{t.id}"] if lf.config.role_type else []),
        [
            {
                "method": "symcc",
                "engine": ENGINE,
                "queries": len(lf.i6_envs),
                "solver_seconds": round(lf.i6_seconds, 3),
                "environments": [f"{p} x {a} x {r}" for p, a, r in lf.i6_envs],
                "artifacts": [f"pa-{t.id}-lf-model", f"pa-{t.id}-lf-bindings"],
            }
        ],
        target=t.id,
        counterexamples=cxs or None,
        statement="For every principal, table/column/row, action and attribute value: "
        "LF model + bindings allows => the source allows."
        + (f" Failing: {'; '.join(lf.i6_failing)}" if lf.i6_failing else ""),
    )
    b.add_assumption(
        f"T-LF.{t.id}",
        "platform-model",
        "Lake Formation semantics: grants combine as a union, LF-Tags inherit database -> table -> "
        "column, a full-table grant covers every row, a data cells filter only its rows and columns",
        "unvalidated",
        target=t.id,
        artifact=model,
        method="integration tests against a real account (planned)",
    )
    rt = lf.config.role_type
    b.add_assumption(
        f"T-LFBIND.{t.id}",
        "data-binding",
        "The named roles and catalog resources have exactly the attributes of the entity snapshot"
        + (
            f"; each IAM session is exactly one {rt}, and users' attributes are not pinned (every value)"
            if rt
            else ""
        ),
        "unvalidated",
        target=t.id,
        artifact=binds,
    )
    if rt:
        b.add_assumption(
            f"T-LF-SESSION.{t.id}",
            "data-binding",
            session_tag_assumption(lf.config),
            "unvalidated",
            target=t.id,
            artifact=b.add_input(t.config, "platform-model", target=t.id),
            method="lint L8 checks every attribute a data rule reads is declared with its source; "
            "the IdP and the roles' sts:TagSession trust conditions are not checked yet",
        )
    acct = lf.account
    if t.account_state is None:
        b.add_assumption(
            acct_id,
            "platform-model",
            "No IAMAllowedPrincipals grant and no IAM S3 access to registered locations (8a.1, 8a.3)",
            "unvalidated",
            target=t.id,
        )
    else:
        b.add_assumption(
            acct_id,
            "platform-model",
            "The account state lists every IAMAllowedPrincipals grant and IAM S3 access to registered "
            "locations; they are part of the proved model",
            "partially-validated",
            target=t.id,
            method="declared account state (no live discovery yet)",
        )
        text = t.account_state.read_text()
        where = b.add_input(t.account_state, "platform-model", target=t.id)
        for db in acct.iam_allowed_principals:
            b.add_finding(
                "lakeformation/iam-allowed-principals",
                "error",
                f"IAMAllowedPrincipals is still granted on database {db}: every IAM principal with "
                "Glue and S3 access bypasses the LF plan",
                hole_class="8a.1",
                target=t.id,
                property=pid,
                location=_loc(where, text, "iam_allowed_principals"),
            )
        for p, dbs in acct.s3_access.items():
            for db in dbs:
                b.add_finding(
                    "lakeformation/s3-bypass",
                    "error",
                    f"{p} can read the registered S3 location of database {db} directly, bypassing LF",
                    hole_class="8a.3",
                    target=t.id,
                    property=pid,
                    location=_loc(where, text, p),
                )
    for g in lf.gaps:
        b.add_finding("lakeformation/completeness-gap", "note", f"fail closed: {g}", target=t.id)
    comp = lf.completeness or {}
    untrans = [
        {
            "rule": e["rule"],
            "reasons": ["platform-limit"],
            "handling": "omitted-permit",
            "detail": e["via"],
            "acknowledged": _ack(cfg, e["rule"]),
        }
        for e in lf.report
        if e["status"] == "untranslatable"
    ]
    b.targets[t.id] = {
        "id": t.id,
        "kind": "lakeformation",
        "plan": [plan, model, binds, *emitted],
        "soundness": pid,
        "completeness": {
            "requests_checked": int(comp.get("requests", 0)),
            "gaps": _gaps_json(comp),
        },
        "untranslatable": untrans,
        "drift": {"status": "not-checked"},
    }
    grants = {n: g for n, g in enumerate(lf.grants, start=1)}
    by_rule = {e["rule"]: e for e in lf.report}
    for rule in rules:
        e = by_rule.get(rule.id)
        if e is None:
            b.link(rule.id, t.id, "not-applicable", [])
            continue
        elements = [f"{plan}#grant-{n}" for n, g in grants.items() if rule.id in g.source_rules]
        elements += [f"{plan}#dcf-{f.name}" for f in lf.filters if rule.id in f.source_rules]
        if e["status"] == "untranslatable":
            b.link(rule.id, t.id, "untranslatable", [])
        elif rule.effect == "forbid":
            b.link(rule.id, t.id, "narrowed", [], str(e["via"]))
        else:
            b.link(rule.id, t.id, "exact", elements, None if elements else str(e["via"]))


def _gaps_json(comp: dict[str, Any]) -> list[dict[str, Any]]:
    """Completeness gaps grouped by the source rule that allows them (audit-report shape)."""
    by_rule = cast("dict[str, list[dict[str, str]]]", comp.get("gaps_by_rule", {}))
    return [{"rule": r, "count": len(reqs), "examples": reqs[:5]} for r, reqs in sorted(by_rule.items())]


def _tenant_property(b: ReportBuilder, t: TargetSpec, lh: LakehousePlan, plan_dir: Path) -> None:
    """Standard invariant for a lakehouse target with a tenant label (ngl.7)."""
    pid = f"TENANT.{t.id}"
    b.add_proof_artifact(f"pa-{t.id}-lh-envelope", "derived-policy", plan_dir / LH_ENVELOPE, pid)
    b.add_property(
        pid,
        f"Lakehouse mappings never reach another tenant than {lh.config.tenant!r} (or another zone)",
        "invariant",
        RESULT[lh.tenant] if lh.tenant else "not-run",
        "proof",
        t.required_assurance,
        ["T-CEDAR", "T-SOLVER", f"T-LH.{t.id}", f"T-LHBIND.{t.id}"],
        [
            {
                "method": "symcc",
                "engine": ENGINE,
                "queries": len(lh.i6_envs),
                "environments": [f"{p} x {a} x {r}" for p, a, r in lh.i6_envs],
                "artifacts": [f"pa-{t.id}-lh-model", f"pa-{t.id}-lh-bindings", f"pa-{t.id}-lh-envelope"],
            }
        ],
        target=t.id,
        statement="lakehouse model + bindings allows => the resource's tenant label is the target's tenant "
        "(and its zone one of the configured zones)"
        + (f". Failing: {'; '.join(lh.tenant_failing)}" if lh.tenant_failing else ""),
    )


def _desired(b: ReportBuilder, t: TargetSpec, lh: LakehousePlan, plan_dir: Path, desired: Path) -> None:
    """desired.json checked against the proved mappings, and attested (ngl.10)."""
    acct = lh.account.data if lh.account is not None else None
    problems = check_desired(json.loads(desired.read_text()), lh.to_json(), acct)
    # an attested subject inside the bundle: the reconciler package carries it
    copy = plan_dir / "desired.json"
    copy.write_bytes(desired.read_bytes())
    b.add_input(copy, "target-plan", target=t.id, derived_from=[plan_dir / "lakehouse-plan.json"])
    for pr in problems:
        b.add_finding("lakehouse/desired-mismatch", "error", pr, target=t.id)


def _reconciler_property(
    b: ReportBuilder, t: TargetSpec, lh: LakehousePlan, plan_dir: Path, rp: ReconcilerProof
) -> None:
    """RECON.<t>: the reconciler's grant algorithm, run on every label combination,
    allows no more than the lakehouse model (ngl.10); desired.json checked and attested."""
    pid = f"RECON.{t.id}"
    b.add_proof_artifact(f"pa-{t.id}-reconciler", "replay-trace", plan_dir / LH_RECONCILER, pid)
    result = RESULT[rp.status]
    cxs = [
        {
            "id": f"cx-{pid}-{n}",
            "kind": "target-exceeds-source",
            "target": t.id,
            "request": {
                "principal": uid(lh.config.lf.principal_type, u),
                "action": uid("Action", a),
                "resource": uid(rt, rid),
            },
            "expected": "deny",
            "actual": "allow",
            "reproduce": f"authztools translate lakehouse-abac --config {t.config} ... "
            f"(plans/{t.id}/{LH_RECONCILER} lists the request)",
            "artifact": f"pa-{t.id}-reconciler",
        }
        for n, (u, a, rt, rid) in enumerate(rp.wider[:20], start=1)
    ]
    b.add_property(
        pid,
        "The lakehouse reconciler's grants allow no more than the lakehouse model",
        "translation-soundness",
        result,
        "exhaustive",
        "exhaustive",  # the domain is finite by construction: the label vocabulary and the tag values
        [f"T-LH-RECON.{t.id}"],
        [
            {
                "method": "enumeration",
                "engine": "authztools reconciler reference + cedar-policy-cli",
                "total": rp.requests,
                "passed": rp.requests - len(rp.mismatches),
                "artifacts": [f"pa-{t.id}-reconciler"],
            }
        ],
        target=t.id,
        counterexamples=cxs or None,
        domain={
            "description": "eligible roles x declared session-tag values x mapped actions x every "
            f"combination of label values ({rp.tables} synthetic tables)",
            "size": rp.requests,
            "finite_by": str(t.config),
        },
        statement="For every table the reconciler could see (every label combination), every eligible "
        "role and session-tag value: the reconciler's named grants allow => the lakehouse model allows. "
        f"{len(rp.narrower)} requests the model allows get no reconciler grant (fail closed)."
        + (f" Failing: {'; '.join(rp.mismatches[:5])}" if rp.mismatches else ""),
    )
    b.add_assumption(
        f"T-LH-RECON.{t.id}", "platform-model",
        "the deployed reconciler is terraform-aws-lakehouse v0.6.0's, whose desired_grants equals "
        "authztools' reference grant for grant, and its AWS calls make exactly those grants; exactly the "
        "native mappings' eligible principals carry the tenant's eligibility tag (a role tag no session "
        "can set); Lake Formation evaluates the principal-tag conditions as Cedar string equality",
        "unvalidated", target=t.id,
        method="differential test against the released reconciler (tests/test_lakehouse_reconciler.py); "
        "the module's abac-eligible-check; sandbox S1",
    )  # fmt: skip


def _lakehouse(
    b: ReportBuilder, t: TargetSpec, lh: LakehousePlan, cfg: ReportConfig, out: Path, rules: list[Any]
) -> None:
    """A lakehouse-abac target: generated attribute mappings, proved against the module model."""
    plan_dir = out / "plans" / t.id
    lh.write(plan_dir)
    plan = b.add_input(
        plan_dir / "lakehouse-plan.json", "target-plan", target=t.id, derived_from=[cfg.policies]
    )
    model = b.add_input(
        plan_dir / "lakehouse_model.cedar", "target-plan", target=t.id, derived_from=[cfg.policies]
    )
    binds = b.add_input(
        plan_dir / "lakehouse_bindings.cedar", "target-plan", target=t.id, derived_from=[cfg.entities]
    )
    tfvars = plan_dir / tfvars_path(lh.config.tenant)
    emitted = (  # written only for proved mappings; an attested subject for the lakehouse pipeline
        [b.add_input(tfvars, "target-plan", target=t.id, derived_from=[cfg.policies])]
        if tfvars.is_file()
        else []
    )
    b.add_proof_artifact(
        f"pa-{t.id}-lh-model", "derived-policy", plan_dir / "lakehouse_model.cedar", f"I6.{t.id}"
    )
    b.add_proof_artifact(
        f"pa-{t.id}-lh-bindings", "derived-policy", plan_dir / "lakehouse_bindings.cedar", f"I6.{t.id}"
    )
    pid = f"I6.{t.id}"
    cxs: list[dict[str, Any]] = []
    for n, (env, m) in enumerate(lh.i6_counterexamples, start=1):
        rec = record(f"cx-{pid}-{n}", m)
        replay = Replay("implies", env, cfg.schema, (plan_dir / LH_MODEL_AND_BINDINGS, cfg.policies))
        b.add_proof_artifact(rec["id"], "counterexample", evidence.write(out, rec, replay), pid)
        cxs.append(rec)
    ids = [f"T-LH.{t.id}", f"T-LHBIND.{t.id}", f"T-LH-SESSION.{t.id}", f"T-LH-ACCOUNT.{t.id}"]
    b.add_property(
        pid,
        "Lakehouse attribute mappings allow no more than the source (every session-tag value)",
        "translation-soundness",
        RESULT[lh.i6] if lh.i6 else "not-run",
        "proof",
        t.required_assurance,
        ["T-CEDAR", "T-SOLVER", *ids],
        [
            {
                "method": "symcc",
                "engine": ENGINE,
                "queries": len(lh.i6_envs),
                "solver_seconds": round(lh.i6_seconds, 3),
                "environments": [f"{p} x {a} x {r}" for p, a, r in lh.i6_envs],
                "artifacts": [f"pa-{t.id}-lh-model", f"pa-{t.id}-lh-bindings"],
            }
        ],
        target=t.id,
        counterexamples=cxs or None,
        statement="For every user of an eligible role, session-tag value, table/column and mapped action: "
        "lakehouse model + bindings allows => the source allows."
        + (f" Failing: {'; '.join(lh.i6_failing)}" if lh.i6_failing else ""),
    )
    if lh.envelope:
        _tenant_property(b, t, lh, plan_dir)
    if lh.reconciler is not None:
        _reconciler_property(b, t, lh, plan_dir, lh.reconciler)
    if t.desired is not None:  # with or without native mappings: a stale file is still caught
        _desired(b, t, lh, plan_dir, t.desired)
    tb = {x["text"]: x for x in lh.trust_base()}
    texts = list(tb)
    b.add_assumption(
        ids[0], "platform-model", texts[0], "unvalidated", target=t.id, artifact=model,
        method="lfverify equivalence cases in the lakehouse sandbox (planned)",
    )  # fmt: skip
    b.add_assumption(
        ids[1], "data-binding", texts[2] + "; " + texts[3], "unvalidated", target=t.id, artifact=binds
    )
    b.add_assumption(
        ids[2], "data-binding", texts[4], "unvalidated", target=t.id,
        artifact=b.add_input(t.config, "platform-model", target=t.id),
        method="lint L8 checks every attribute a data rule reads is declared with its source",
    )  # fmt: skip
    if t.account_state is not None:  # the account state's grants are part of the proved model
        b.add_assumption(
            ids[3], "platform-model", texts[1], "unvalidated", target=t.id,
            artifact=b.add_input(t.account_state, "platform-model", target=t.id),
            method="authztools lakehouse drift: every live grant is the reconciler's, declared, or drift",
        )  # fmt: skip
    else:
        b.add_assumption(ids[3], "platform-model", texts[1], "unvalidated", target=t.id)
    for g in lh.gaps:
        b.add_finding("lakehouse/completeness-gap", "note", f"fail closed: {g}", target=t.id)
    comp = lh.completeness or {}
    b.targets[t.id] = {
        "id": t.id,
        "kind": "lakehouse-abac",
        "plan": [plan, model, binds, *emitted],
        "soundness": pid,
        "completeness": {
            "requests_checked": int(comp.get("requests", 0)),
            "gaps": _gaps_json(comp),
        },
        "untranslatable": [
            {
                "rule": e["rule"],
                "reasons": e.get("reasons", ["platform-limit"]),
                "handling": e.get("handling", "omitted-permit"),
                "detail": e["via"],
                "acknowledged": _ack(cfg, e["rule"]),
            }
            for e in lh.report
            if e["status"] == "untranslatable"
        ],
        "drift": {"status": "not-checked"},
    }
    by_rule = {e["rule"]: e for e in lh.report}
    for rule in rules:
        e = by_rule.get(rule.id)
        if e is None:
            b.link(rule.id, t.id, "not-applicable", [])
        elif e["status"] == "untranslatable":
            b.link(rule.id, t.id, "untranslatable", [])
        elif rule.effect == "forbid":
            b.link(rule.id, t.id, "narrowed", [], str(e["via"]))
        else:
            elements = [f"{plan}#{m.name}" for m in lh.mappings if rule.id in m.source_rules]
            b.link(rule.id, t.id, "exact", elements, None if elements else str(e["via"]))


def _loc(path: str, text: str, needle: str) -> dict[str, Any]:
    """The first non-comment line of a YAML file that mentions `needle`."""
    for n, line in enumerate(text.splitlines(), start=1):
        if needle in line and not line.lstrip().startswith("#"):
            return {"path": path, "start_line": n}
    return {"path": path}


def sha(path: Path) -> str:
    return sha256_file(path)

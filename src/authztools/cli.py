"""`authztools` command line."""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any, cast

from authztools import __version__
from authztools.toolchain import CORE, Toolchain, ToolchainError, ToolNotFoundError
from authztools.translate.keto.safety import ACCEPTABLE

EXIT_UNSOUND = 1
EXIT_REFUSED = 2
EXIT_TOOLCHAIN = 3


def _toolchain(args: argparse.Namespace) -> int:
    del args
    info = list(Toolchain.discover().info())
    for optional in ("keto", "cosign"):
        with contextlib.suppress(ToolNotFoundError):  # optional; a wrong version still fails
            info += Toolchain.discover([optional]).info()
    print(json.dumps({"toolchain": [asdict(t) for t in info]}, indent=2))
    return 0


def _translate_keto(args: argparse.Namespace) -> int:
    from authztools.translate.keto import TranslationError, translate  # noqa: PLC0415

    tc = Toolchain.discover()
    try:
        t = translate(tc, args.schema, args.policies, args.entities, prove=not args.no_proof)
    except TranslationError as e:
        print(f"authztools: Keto translation refused: {e}", file=sys.stderr)
        return EXIT_REFUSED
    t.write(args.out)
    s = t.summary()
    print(
        f"wrote {args.out}: {s['tuples']} tuples, max_read_depth {s['max_read_depth']} "
        f"(needs {s['required_read_depth']}), negated relations flattened: {s['negated_relations']}"
    )
    for f in s["untranslatable"]:
        print(f"  untranslatable: {f['rule']} `{f['leaf']}` ({f['reason']}) -> {f['replaced_with']}")
    if t.i6 is not None:
        print(f"  I6 (Keto model + assumptions => source): {t.i6.status.value}")
        if t.i6.status.value != "proved":
            return EXIT_UNSOUND
    return 0


def _row(r: object) -> str:
    d = vars(r)
    ctx = f" ctx={d['context']}" if d["context"] else ""
    return f"{d['principal']} {d['action']} {d['resource']}{ctx}: cedar {d['cedar']}, keto {d['keto']}"


def _keto_diff(args: argparse.Namespace) -> int:
    from authztools.translate.keto import TranslationError, translate  # noqa: PLC0415
    from authztools.translate.keto.live import diff  # noqa: PLC0415

    tc = Toolchain.discover([*CORE, "keto"])
    try:
        t = translate(tc, args.schema, args.policies, args.entities, prove=False)
        r = diff(tc, t, args.schema, args.policies, args.entities)
    except TranslationError as e:
        print(f"authztools: Keto translation refused: {e}", file=sys.stderr)
        return EXIT_REFUSED
    print(
        f"Keto live diff: {r.requests} requests (exhaustive over the snapshot); "
        f"{len(r.holes)} holes, {len(r.unexplained_gaps)} unexplained gaps, "
        f"{len(r.gaps)} gaps from reported fail-closed rules, {len(r.errors)} errors"
    )
    for label, rows in (("HOLE", r.holes), ("ERROR", r.errors), ("SILENT DENY", r.unexplained_gaps)):
        for row in rows[:10]:
            print(f"  {label}: {_row(row)}")
    if args.json:
        args.json.write_text(json.dumps(r.to_json(), indent=1) + "\n")
    return 0 if r.passed else EXIT_UNSOUND


def _keto_drift(args: argparse.Namespace) -> int:
    from authztools.toolchain import KetoClient  # noqa: PLC0415
    from authztools.translate.keto import TranslationError, translate  # noqa: PLC0415
    from authztools.translate.keto.live import drift  # noqa: PLC0415

    tc = Toolchain.discover()
    try:
        t = translate(tc, args.schema, args.policies, args.entities, prove=False)
    except TranslationError as e:
        print(f"authztools: Keto translation refused: {e}", file=sys.stderr)
        return EXIT_REFUSED
    r = drift(KetoClient(args.read_url), t)
    failing = [i for i in r.items if i.fails_open]
    print(f"Keto drift: {len(r.items)} differences, {len(failing)} fail open")
    for i in r.items[:50]:
        tag = "FAIL-OPEN" if i.fails_open else "drift"
        mat = " (stale materialised relation)" if i.materialised else ""
        print(f"  {tag} {i.kind}{mat}: {json.dumps(i.tuple, sort_keys=True)}")
    if args.json:
        args.json.write_text(json.dumps(r.to_json(), indent=1) + "\n")
    return 0 if r.passed else EXIT_UNSOUND


def _keto_verify_live(args: argparse.Namespace) -> int:
    from authztools.toolchain import KetoClient  # noqa: PLC0415
    from authztools.translate.keto import TranslationError, translate  # noqa: PLC0415
    from authztools.translate.keto.live import verify_live  # noqa: PLC0415

    try:
        t = translate(Toolchain.discover(), args.schema, args.policies, args.entities, prove=False)
    except TranslationError as e:
        print(f"authztools: Keto translation refused: {e}", file=sys.stderr)
        return EXIT_REFUSED
    r = verify_live(KetoClient(args.read_url), t, args.entities)
    print(
        f"Keto live check: {r.requests} requests; {len(r.wrongly_allowed)} wrongly allowed, "
        f"{len(r.wrongly_denied)} wrongly denied, {len(r.errors)} errors"
    )
    for label, rows in (("WRONGLY ALLOWED", r.wrongly_allowed), ("wrongly denied", r.wrongly_denied)):
        for u, a, n, o in rows[:10]:
            print(f"  {label}: {u} {a} {n}:{o}")
    for u, a, n, o, d in r.errors[:10]:
        print(f"  ERROR: {u} {a} {n}:{o}: {d}")
    if args.json:
        args.json.write_text(json.dumps(r.to_json(), indent=1) + "\n", encoding="utf-8")
    return 0 if r.passed else EXIT_UNSOUND


def _print_findings(findings: list[Any], accepted: set[str]) -> list[Any]:
    blocking = [f for f in findings if f.code not in accepted]
    for f in findings:
        tag = "accepted" if f.code in accepted else "ERROR"
        print(f"  {tag} {f.code}: {f.message}")
    return blocking


def _accepted(args: argparse.Namespace) -> set[str] | None:
    acc = set(args.accept or [])
    bad = acc - ACCEPTABLE
    if bad:
        print(f"authztools: cannot accept {sorted(bad)}; acceptable: {sorted(ACCEPTABLE)}", file=sys.stderr)
        return None
    return acc


def _keto_check_config(args: argparse.Namespace) -> int:
    from authztools.translate.keto import TranslationError, translate  # noqa: PLC0415
    from authztools.translate.keto.safety import check_config  # noqa: PLC0415

    accepted = _accepted(args)
    if accepted is None:
        return EXIT_REFUSED
    try:
        t = translate(Toolchain.discover(), args.schema, args.policies, args.entities, prove=False)
    except TranslationError as e:
        print(f"authztools: Keto translation refused: {e}", file=sys.stderr)
        return EXIT_REFUSED
    findings = check_config(args.config.read_text(), t.required_read_depth)
    print(f"{args.config}: {len(findings)} findings")
    return EXIT_UNSOUND if _print_findings(findings, accepted) else 0


def _keto_apply(args: argparse.Namespace) -> int:
    from authztools.toolchain import KetoClient, ProofStatus  # noqa: PLC0415
    from authztools.translate.keto import TranslationError, translate  # noqa: PLC0415
    from authztools.translate.keto.apply import ApplyError, execute, plan  # noqa: PLC0415
    from authztools.translate.keto.live import drift  # noqa: PLC0415
    from authztools.translate.keto.safety import check_config, preflight  # noqa: PLC0415

    accepted = _accepted(args)
    if accepted is None:
        return EXIT_REFUSED
    try:
        t = translate(Toolchain.discover(), args.schema, args.policies, args.entities, prove=True)
    except TranslationError as e:
        print(f"authztools: Keto translation refused: {e}", file=sys.stderr)
        return EXIT_REFUSED
    if t.i6 is None or t.i6.status is not ProofStatus.PROVED:
        print("authztools: refusing to apply: I6 soundness proof did not pass", file=sys.stderr)
        return EXIT_REFUSED
    keto = KetoClient(args.read_url, args.write_url)
    namespaces = [t.encoding.principal_type, *sorted(t.encoding.group_types), *t.encoding.namespaces]
    findings = check_config(args.config.read_text(), t.required_read_depth)
    findings += preflight(keto, namespaces, args.exposed_url or [])
    print(f"preflight: {len(findings)} findings")
    if _print_findings(findings, accepted):
        print("authztools: refusing to apply; nothing written", file=sys.stderr)
        return EXIT_REFUSED
    try:
        p = plan(keto, t)
    except ApplyError as e:
        print(f"authztools: refusing to apply: {e}; nothing written", file=sys.stderr)
        return EXIT_REFUSED
    print(f"plan: {p.changes} tuple changes")
    for kind, tuples in p.steps:
        print(f"  {kind}: {len(tuples)}")
    if args.dry_run or not p.changes:
        return 0
    execute(keto, p)
    left = drift(keto, t).items
    if left:
        print(f"authztools: {len(left)} differences remain after apply", file=sys.stderr)
        return EXIT_UNSOUND
    print("applied; no drift")
    return 0


def _explain(args: argparse.Namespace) -> int:
    from authztools.verify.counterexample import CounterexampleError  # noqa: PLC0415
    from authztools.verify.evidence import explain  # noqa: PLC0415

    try:
        e = explain(Toolchain.discover(), args.bundle, args.counterexample)
    except CounterexampleError as err:
        print(f"authztools: {err}", file=sys.stderr)
        return EXIT_REFUSED
    r = e.record
    req = r["request"]
    print(f"{r['id']} ({r['kind']}): {req['principal']} {req['action']} {req['resource']}")
    if r["request"].get("context"):
        print(f"  context: {json.dumps(r['request']['context'])}")
    print(f"  entities: {len(r.get('entities', []))}")
    print(f"  property: {e.replay.query} {list(e.replay.env)}")
    for path, res in zip(e.replay.policies, e.results, strict=True):
        rules = ", ".join(res.determining_policies) or "no policy applied"
        print(f"  {path.name}: {res.decision.value} ({rules})")
    print(f"  expected {r.get('expected')}, recorded actual {r.get('actual')}")
    print("reproduced" if e.reproduced else "NOT reproduced")
    return 0 if e.reproduced else EXIT_UNSOUND


def _lint_dogwood(args: argparse.Namespace) -> int:
    from authztools.lint.dogwood import lint_file  # noqa: PLC0415

    tc = Toolchain.discover()
    errors = 0
    for path in args.files:
        for f in sorted(lint_file(tc, path), key=lambda f: (f.line, f.column, f.code)):
            if f.severity in ("info",) and not args.verbose:
                continue
            pol = f" [{f.policy}]" if f.policy else ""
            print(f"{path}:{f.line}:{f.column}: {f.severity} {f.code}{pol}: {f.message}")
            errors += f.severity == "error"
    return EXIT_UNSOUND if errors else 0


def _rank(spec: str) -> tuple[str, tuple[int, int]]:
    attr, _, rng = spec.partition("=")
    lo, sep, hi = rng.partition("..")
    try:
        if not attr or not sep or int(lo) > int(hi):
            raise ValueError
        return attr, (int(lo), int(hi))
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected ATTR=LOW..HIGH, got {spec!r}") from None


def _lint_cedar(args: argparse.Namespace) -> int:
    from authztools.lint.cedar import LintConfig, lint, session_tags  # noqa: PLC0415

    tc = Toolchain.discover()
    session = session_tags(args.lakeformation_config.read_text()) if args.lakeformation_config else None
    cfg = LintConfig(ranks=dict(args.rank or []), tool_group=args.tool_group, session=session)
    errors = 0
    for loc in lint(tc, args.schema, args.policies, args.entities, cfg):
        f = loc.finding
        where = f"{loc.path}:{loc.line}" if loc.line else str(loc.path)
        subject = f" [{f.subject}]" if f.subject else ""
        hole = f" (hole {f.hole_class})" if f.hole_class else ""
        print(f"{where}: {f.severity} {f.code}{subject}: {f.message}{hole}")
        errors += f.severity == "error"
    return EXIT_UNSOUND if errors else 0


def _lint_rebac(args: argparse.Namespace) -> int:
    from authztools.ir import rebac  # noqa: PLC0415

    tc = Toolchain.discover()
    try:
        decl = rebac.load(args.declarations.read_text(), tc.cedar.translate_schema(args.schema))
    except rebac.DeclarationError as e:
        for f in e.findings:
            print(f"{args.declarations}: {f.severity} {f.code} [{f.where}]: {f.message}")
        return EXIT_UNSOUND
    entities = json.loads(args.entities.read_text())
    findings = rebac.lint_snapshot(decl, entities, materialised=args.materialise is None)
    for f in findings:
        print(f"{args.entities}: {f.severity} {f.code} [{f.where}]: {f.message}")
    if findings:
        return EXIT_UNSOUND
    if args.materialise is not None:
        args.materialise.write_text(json.dumps(rebac.materialise(decl, entities), indent=1) + "\n")
        print(f"wrote {args.materialise} with the derived Userset edges")
    return 0


def _lint_agentcore_bounds(args: argparse.Namespace) -> int:
    from authztools.translate.agentcore.bounds import BoundsError, lint_bounds  # noqa: PLC0415

    tc = Toolchain.discover()
    errors = 0
    for path in args.files:
        try:
            findings = lint_bounds(tc.cedar.translate_policy(path), args.exact or [])
        except BoundsError as e:
            print(f"{path}: error AC-BOUND-2: {e}")
            errors += 1
            continue
        for f in findings:
            print(f"{path}: error {f.code} [{f.rule}]: {f.message}")
        errors += len(findings)
    return EXIT_UNSOUND if errors else 0


def _translate_lakeformation(args: argparse.Namespace) -> int:
    from authztools.translate.lakeformation.config import LakeFormationError  # noqa: PLC0415
    from authztools.translate.lakeformation.translator import AccountState, translate  # noqa: PLC0415

    tc = Toolchain.discover()
    try:
        account = AccountState.load(args.account_state.read_text()) if args.account_state else None
        t = translate(
            tc, args.schema, args.policies, args.entities, args.config.read_text(),
            account=account, prove=not args.no_proof,
        )  # fmt: skip
    except LakeFormationError as e:
        print(f"authztools: Lake Formation translation refused: {e}", file=sys.stderr)
        return EXIT_REFUSED
    t.write(args.out)
    print(f"wrote {args.out}: {len(t.grants)} tag-expression grants, {len(t.filters)} data cells filters")
    if t.i6 is not None and t.i6.value == "proved":
        print("  deploy with terraform/main.tf.json or cloudformation/lakeformation.template.json,")
        print("  then run revoke-iam-allowed-principals.sh once (IaC cannot revoke existing grants)")
    else:
        print("  no Terraform, CloudFormation or revoke script: they are written only for a proved plan")
    for r in t.report:
        if r["status"] != "translated":
            print(f"  {r['status']} {r['rule']}: {r['via']}")
    for g in t.gaps:
        print(f"  completeness gap (fail closed): {g}")
    if t.i6 is not None:
        print(f"  I6 (LF model + bindings => source): {t.i6.value}")
        for f in t.i6_failing:
            print(f"    {f}")
        c = t.completeness or {}
        print(
            f"  completeness over the snapshot: {c.get('requests')} requests, "
            f"{len(c.get('source_allows_lf_denies', []))} gaps, "
            f"{len(c.get('lf_allows_source_denies', []))} LF allows the source denies"
        )
        if t.i6.value != "proved":
            return EXIT_UNSOUND
    return 0


def _translate_lakehouse(args: argparse.Namespace) -> int:
    from authztools.translate.lakeformation.config import LakeFormationError  # noqa: PLC0415
    from authztools.translate.lakehouse.account import load_account  # noqa: PLC0415
    from authztools.translate.lakehouse.translator import proof_gates, tfvars_path, translate  # noqa: PLC0415

    tc = Toolchain.discover()
    try:
        account = load_account(args.account_state.read_text()) if args.account_state else None
        t = translate(
            tc, args.schema, args.policies, args.entities, args.config.read_text(), prove=not args.no_proof,
            account=account,
        )  # fmt: skip
    except LakeFormationError as e:  # LakehouseError included
        print(f"authztools: lakehouse translation refused: {e}", file=sys.stderr)
        return EXIT_REFUSED
    t.write(args.out)
    out = tfvars_path(t.config.tenant)
    print(f"wrote {args.out}: {len(t.mappings)} attribute mappings for tenant {t.config.tenant}")
    if t.deployable():
        print(
            f"  give {out} to the terraform-aws-lakehouse deployment (it writes no Lake Formation resources)"
        )
    else:
        why = "; ".join(proof_gates(t.to_json()))
        print(f"  no {out}: it is written only when every proof passes ({why})")
    for r in t.report:
        if r["status"] != "translated":
            print(f"  {r['status']} {r['rule']}: {r['via']}")
    for g in t.gaps:
        print(f"  completeness gap (fail closed): {g}")
    if t.i6 is not None:
        print(f"  I6 (lakehouse model + bindings => source): {t.i6.value}")
        for f in t.i6_failing:
            print(f"    {f}")
        c = t.completeness or {}
        print(
            f"  completeness over the snapshot: {c.get('requests')} requests, "
            f"{len(c.get('source_allows_lf_denies', []))} gaps, "
            f"{len(c.get('lf_allows_source_denies', []))} mappings allow what the source denies"
        )
        if t.tenant is not None:
            print(f"  never cross-tenant (model + bindings => tenant {t.config.tenant!r}): {t.tenant.value}")
            for f in t.tenant_failing:
                print(f"    {f}")
        if t.reconciler is not None:
            rp = t.reconciler
            print(
                f"  reconciler algorithm (every label combination => model): {rp.status.value}, "
                f"{rp.requests} requests over {rp.tables} label combinations, {len(rp.narrower)} fail closed"
            )
            for f in rp.mismatches[:10]:
                print(f"    {f}")
        recon_bad = t.reconciler is not None and t.reconciler.status.value != "proved"
        if t.i6.value != "proved" or (t.tenant is not None and t.tenant.value != "proved") or recon_bad:
            return EXIT_UNSOUND
    return 0


def _translate_agentcore(args: argparse.Namespace) -> int:
    from authztools.translate.agentcore.bounds import BoundsError  # noqa: PLC0415
    from authztools.translate.agentcore.translator import AgentCoreError, translate  # noqa: PLC0415

    tc = Toolchain.discover()
    try:
        t = translate(tc, args.schema, args.policies, args.config.read_text(), prove=not args.no_proof)
    except (AgentCoreError, BoundsError) as e:
        print(f"authztools: AgentCore translation refused: {e}", file=sys.stderr)
        return EXIT_REFUSED
    t.write(args.out)
    print(f"wrote {args.out}: {len(t.rules)} AgentCore policies")
    for r in t.rules:
        for c in r.bound_changes:
            print(
                f"  bound {r.source}: `{c.source}` -> `{c.emitted}`" + (f" (gap: {c.gap})" if c.gap else "")
            )
        for f in r.foldings:
            print(f"  untranslatable {r.source}: `{f.leaf}` ({f.reason}) -> {f.replaced_with}")
    for rule, why in t.skipped:
        print(f"  skipped {rule}: {why}")
    if t.exact_assumed:
        print(f"  trust base: exact number parameters {sorted(t.exact_assumed)}")
    if t.i6 is not None:
        print(f"  I6 (AgentCore output + claim-encoding assumptions => source): {t.i6.value}")
        for f in t.i6_failing:
            print(f"    {f}")
        if t.i6.value != "proved":
            return EXIT_UNSOUND
    return 0


def _translate_google(args: argparse.Namespace) -> int:
    from authztools.translate.google.translator import GoogleError, translate  # noqa: PLC0415

    tc = Toolchain.discover()
    try:
        plan = translate(tc, args.schema, args.policies, args.entities, args.config.read_text())
    except GoogleError as e:
        print(f"authztools: Google translation refused: {e}", file=sys.stderr)
        return EXIT_REFUSED
    doc = plan.to_json()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, indent=1) + "\n")
    print(f"wrote {args.out}: mode {plan.config.mode}, {len(plan.rules)} UAP rules")
    for r in doc["untranslatable"]:
        print(f"  untranslatable {r['rule']} ({', '.join(r['tools'])}): {r['reason']}")
    i6 = plan.i6 or {}
    print(f"  I6 ({i6.get('assurance')}, {i6.get('requests')} requests): {i6.get('status')}")
    for u in i6.get("unsound", [])[:5]:
        print(f"    {u}")
    return 0 if i6.get("status") == "proved" else EXIT_UNSOUND


def _verify(args: argparse.Namespace) -> int:
    from authztools.verify import evidence  # noqa: PLC0415
    from authztools.verify.hygiene import hygiene  # noqa: PLC0415
    from authztools.verify.invariants import InvariantError, load, summary, verify  # noqa: PLC0415

    tc = Toolchain.discover()
    try:
        invariants = load(args.invariants)
        # With a bundle, derived (TPE) envelopes are kept in it, so replays can still read them.
        workdir = args.bundle / "evidence" / "proofs" if args.bundle else None
        results = verify(tc, args.schema, args.policies, args.entities, invariants, workdir=workdir)
    except InvariantError as e:
        print(f"authztools: {e}", file=sys.stderr)
        return EXIT_REFUSED
    ok = True
    for r in results:
        stats = f"({r.queries} SymCC queries, {r.seconds}s)"
        print(f"{r.invariant.id}: {r.status.value.upper():8} {stats} {r.invariant.title}")
        if r.note:
            print(f"   {r.note}")
        for o in r.failing():
            cx = o.counterexample
            where = f" counterexample {cx['id']}" if cx else (f" ({o.note})" if o.note else "")
            print(f"   {o.result.status.value} in {list(o.env)}{where}")
        ok &= r.status.value == "proved"
    doc: dict[str, Any] = {"invariants": summary(results)}
    if args.hygiene:
        hs = hygiene(tc, args.schema, args.policies)
        doc["hygiene"] = {
            h.rule: {
                "effect": h.effect,
                "flags": h.flags,
                "may_error": [list(e) for e in h.may_error],
                "errors": h.errors,
            }
            for h in hs
        }
        for h in hs:
            if h.flags:
                print(f"hygiene {h.rule}: {', '.join(h.flags)}")
        ok &= not any(h.errors for h in hs)
    if args.bundle:
        n = 0
        for r in results:
            for o in r.outcomes:
                if o.counterexample and o.replay:
                    evidence.write(args.bundle, o.counterexample, o.replay)
                    n += 1
        print(f"wrote {n} counterexamples to {args.bundle}/evidence/counterexamples/")
    if args.json:
        args.json.write_text(json.dumps(doc, indent=1) + "\n")
    return 0 if ok else EXIT_UNSOUND


def _report(args: argparse.Namespace) -> int:
    from authztools.report.run import ReportError, generate, load_config  # noqa: PLC0415

    try:
        cfg = load_config(args.config)
        if args.signing_key:
            cfg = replace(cfg, signing=replace(cfg.signing, key=args.signing_key))
        names = [*CORE, "cosign"] if args.profile == "release" else list(CORE)
        r = generate(
            Toolchain.discover(names),
            cfg,
            args.out,
            profile=args.profile,
            command=["authztools", "report", "--config", str(args.config), "--out", str(args.out)],
        )
    except ReportError as e:
        print(f"authztools: {e}", file=sys.stderr)
        return EXIT_REFUSED
    v = r["verdict"]
    print(
        f"wrote {args.out}: verdict {v['status'].upper()} ({len(r['properties'])} properties, "
        f"{len(r['findings'])} findings)"
    )
    for x in v["reasons"]:
        print(f"  {x['code']}: {x['ref']}" + (f" ({x['detail']})" if x.get("detail") else ""))
    if args.profile == "release":
        print(f"  signed: {args.out / 'report.intoto.jsonl'}")
    return 0 if v["status"] == "pass" else EXIT_UNSOUND


def _verify_attestation(args: argparse.Namespace) -> int:
    from authztools.report.attest import Signing, verify  # noqa: PLC0415

    keyless = (args.certificate_identity, args.certificate_identity_regexp, args.certificate_oidc_issuer,
               args.certificate_github_workflow_repository, args.certificate_github_workflow_ref)  # fmt: skip
    one_identity = bool(args.certificate_identity) != bool(args.certificate_identity_regexp)
    if args.key and any(keyless):
        print("authztools: --key cannot be combined with --certificate-* checks", file=sys.stderr)
        return EXIT_REFUSED
    if not args.key and not (one_identity and args.certificate_oidc_issuer):
        print(
            "authztools: give --key, or --certificate-oidc-issuer with exactly one of "
            "--certificate-identity and --certificate-identity-regexp",
            file=sys.stderr,
        )
        return EXIT_REFUSED
    signing = Signing(
        args.key, args.certificate_identity, args.certificate_oidc_issuer, args.certificate_identity_regexp,
        args.certificate_github_workflow_repository, args.certificate_github_workflow_ref,
    )  # fmt: skip
    deployed: list[tuple[Path, str | None]] = []
    for d in args.deployed:
        path, _, name = d.partition("=")
        deployed.append((Path(path), name or None))
    problems = verify(Toolchain.discover(["cosign"]), args.bundle, signing, args.subject, deployed)
    for p in problems:
        print(f"  FAIL {p}")
    print("attestation verified: signature, every subject digest, and the predicate" if not problems
          else f"attestation NOT verified ({len(problems)} problem(s))")  # fmt: skip
    return EXIT_UNSOUND if problems else 0


def _diff(args: argparse.Namespace) -> int:
    from authztools.report.diff import DiffError, diff, load_report, render_markdown  # noqa: PLC0415

    try:
        d = diff(load_report(args.base), load_report(args.head))
    except DiffError as e:
        print(f"authztools: {e}", file=sys.stderr)
        return EXIT_REFUSED
    md = render_markdown(d, max_rows=args.max_rows)
    if args.json:
        args.json.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.markdown:
        args.markdown.write_text(md, encoding="utf-8")
    print(md, end="")
    return 0


def _config(args: argparse.Namespace) -> int:
    """The validated paths of an authztools.yaml (for CI workflows), as JSON."""
    from authztools.report.run import ReportError, load_config  # noqa: PLC0415

    try:
        cfg = load_config(args.config)
    except (ReportError, OSError, ValueError) as e:
        print(f"authztools: {e}", file=sys.stderr)
        return EXIT_REFUSED
    out: dict[str, Any] = {
        "schema": str(cfg.schema),
        "policies": str(cfg.policies),
        "entities": str(cfg.entities),
        "invariants": str(cfg.invariants),
        "targets": [
            {
                "id": t.id,
                "kind": t.kind,
                "config": str(t.config),
                "account_state": None if t.account_state is None else str(t.account_state),
                "accept": list(t.accept),
            }
            for t in cfg.targets
        ],
    }
    if args.kind is not None and args.target is None:
        print("authztools: --kind needs --target", file=sys.stderr)
        return EXIT_REFUSED
    if args.target is not None:
        match = [t for t in out["targets"] if t["id"] == args.target]
        if not match:
            print(f"authztools: no target {args.target!r} in {args.config}", file=sys.stderr)
            return EXIT_REFUSED
        if args.kind is not None and match[0]["kind"] != args.kind:
            print(
                f"authztools: target {args.target} is kind {match[0]['kind']}, not {args.kind}",
                file=sys.stderr,
            )
            return EXIT_REFUSED
        out["target"] = match[0]
    print(json.dumps(out, indent=1))
    return 0


def _google_client(args: argparse.Namespace) -> Any:
    from authztools.translate.google.live import GoogleClient, http_transport, token_from_env  # noqa: PLC0415

    return GoogleClient(http_transport(token_from_env(args.access_token_env)))


def _google_preflight(args: argparse.Namespace) -> int:
    from authztools.translate.google.live import GoogleApiError, preflight  # noqa: PLC0415
    from authztools.translate.google.translator import GoogleError, load_config  # noqa: PLC0415

    try:
        findings = preflight(_google_client(args), load_config(args.config.read_text()))
    except (GoogleApiError, GoogleError, KeyError) as e:
        print(f"authztools: google preflight could not run: {e}", file=sys.stderr)
        return EXIT_REFUSED
    print(f"preflight: {len(findings)} findings")
    for f in findings:
        print(f"  ERROR {f.code}: {f.message}")
    return EXIT_REFUSED if findings else 0


def _google_drift(args: argparse.Namespace) -> int:
    from authztools.translate.google.live import GoogleApiError, drift  # noqa: PLC0415
    from authztools.translate.google.translator import GoogleError, translate  # noqa: PLC0415

    try:
        plan = translate(
            Toolchain.discover(),
            args.schema,
            args.policies,
            args.entities,
            args.config.read_text(),
            check=False,
        )
        r = drift(_google_client(args), plan)
    except (GoogleApiError, GoogleError, KeyError) as e:
        print(f"authztools: google drift could not run: {e}", file=sys.stderr)
        return EXIT_REFUSED
    failing = [i for i in r.items if i.fails_open]
    print(f"Google drift: {len(r.items)} differences, {len(failing)} fail open")
    for i in r.items[:50]:
        tag = "FAIL-OPEN" if i.fails_open else "drift"
        print(f"  {tag} {i.kind}: {json.dumps(i.detail, sort_keys=True)[:300]}")
    for n in r.not_checked:
        print(f"  not checked: {n}")
    if args.json:
        args.json.write_text(json.dumps(r.to_json(), indent=1) + "\n")
    return 0 if r.passed else EXIT_UNSOUND


def _add_source_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--schema", type=Path, required=True)
    p.add_argument("--policies", type=Path, required=True)
    p.add_argument("--entities", type=Path, required=True, help="Cedar entities JSON (relationship snapshot)")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="authztools", description=__doc__)
    p.add_argument("--version", action="version", version=f"authztools {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    t = sub.add_parser("toolchain", help="check the pinned cedar/cvc5/dogwood and print versions and digests")
    t.set_defaults(func=_toolchain)
    tr = sub.add_parser("translate", help="translate a Cedar policy to an enforcement target")
    trs = tr.add_subparsers(dest="target", required=True)
    k = trs.add_parser("keto", help="Ory Keto: OPL namespaces, relation tuples, keto.yml")
    _add_source_args(k)
    k.add_argument("--out", type=Path, required=True)
    k.add_argument("--no-proof", action="store_true", help="skip the SymCC I6 soundness proof")
    k.set_defaults(func=_translate_keto)
    lf = trs.add_parser(
        "lakeformation", help="AWS Lake Formation: LF-Tags, tag-expression grants, data cells filters"
    )
    _add_source_args(lf)
    lf.add_argument(
        "--config", type=Path, required=True, help="lakeformation.yaml: tags, permissions, row filter"
    )
    lf.add_argument("--out", type=Path, required=True, help="directory for lf-plan.json and the Cedar model")
    lf.add_argument(
        "--account-state",
        type=Path,
        help="account facts outside the plan (IAMAllowedPrincipals, S3 access) to include in the I6 proof",
    )
    lf.add_argument("--no-proof", action="store_true", help="skip the I6 proof and the completeness check")
    lf.set_defaults(func=_translate_lakeformation)
    _add_lakehouse_parser(trs)
    ag = trs.add_parser("agentcore", help="Amazon Bedrock AgentCore Policy (restricted Cedar)")
    ag.add_argument("--schema", type=Path, required=True)
    ag.add_argument("--policies", type=Path, required=True)
    ag.add_argument("--config", type=Path, required=True, help="agentcore.yaml: gateway, tools, claims")
    ag.add_argument("--out", type=Path, required=True)
    ag.add_argument("--no-proof", action="store_true", help="skip the SymCC I6 soundness proof")
    ag.set_defaults(func=_translate_agentcore)
    go = trs.add_parser("google", help="Google Agent Gateway: IAM Unified Access Policy plan (JSON)")
    _add_source_args(go)
    go.add_argument("--config", type=Path, required=True, help="google.yaml: gateway, tools, role classes")
    go.add_argument("--out", type=Path, required=True, help="plan file to write")
    go.set_defaults(func=_translate_google)
    _add_lint_parsers(sub)
    v = sub.add_parser("verify", help="prove invariants with SymCC; confirm and minimise counterexamples")
    _add_source_args(v)
    v.add_argument("--invariants", type=Path, required=True, help="invariants.yaml")
    v.add_argument("--hygiene", action="store_true", help="also report dead, erroring and redundant rules")
    v.add_argument("--bundle", type=Path, help="evidence bundle directory for counterexamples")
    v.add_argument("--json", type=Path, help="write the results as JSON")
    v.set_defaults(func=_verify)
    _add_report_parsers(sub)
    _add_temporal_parsers(sub)
    ex = sub.add_parser("explain", help="replay a counterexample from an audit evidence bundle")
    ex.add_argument("--bundle", type=Path, required=True, help="report bundle directory")
    ex.add_argument("--counterexample", required=True, metavar="ID")
    ex.set_defaults(func=_explain)
    _add_keto_parsers(sub)
    _add_lakehouse_tools(sub)
    return p


def _temporal_prove(args: argparse.Namespace) -> int:
    from authztools.verify import bounded, unbounded  # noqa: PLC0415

    tc = Toolchain.discover()
    try:
        cfg = bounded.load_config(args.properties)
        rules = bounded.load(args.policies)
    except bounded.BoundedError as e:
        print(f"authztools: outside the bounded-trace profile: {e}", file=sys.stderr)
        return EXIT_REFUSED
    k = args.k or cfg.k
    failed = 0
    for p in cfg.properties:
        try:
            r = unbounded.check_property(
                tc,
                rules,
                p,
                k,
                cfg.replay,
                timeout_ms=args.timeout * 1000,
                proved_text=args.policies.read_text(),
            )
        except bounded.BoundedError as e:
            print(f"authztools: {e}", file=sys.stderr)
            return EXIT_REFUSED
        scope = "every trace" if r.scope == "unbounded" else f"every trace of at most {r.k} events"
        line = f"{p.id}: {r.status} for {scope} ({r.seconds:.2f}s)"
        if r.status == "refuted":
            if cfg.replay is not None:
                line += {
                    True: "; confirmed by dogwood replay",
                    False: "; NOT confirmed by replay (abstraction only)",
                    None: "; NOT confirmed: the replay policy is not these policies with tags as attributes",
                }[r.confirmed]
            for e in r.trace:
                verdict = "" if e.allowed is None else (" ALLOW" if e.allowed else " deny")
                line += f"\n    @{e.time} {e.action} {e.kind} {e.fields or ''}{verdict}"
        print(line)
        failed += r.status != "proved"
    print("assumptions: one session per trace; non-decreasing time; Cedar conditions over-approximated")
    return EXIT_UNSOUND if failed else 0


def _add_temporal_parsers(sub: Any) -> None:
    tp = sub.add_parser("temporal", help="Dogwood temporal properties")
    tps = tp.add_subparsers(dest="temporal_command", required=True)
    tpp = tps.add_parser(
        "prove", help="prove rate, budget and prerequisite properties for traces up to k events"
    )
    tpp.add_argument("--policies", type=Path, required=True, help="Cedar + Dogwood policies (.dw)")
    tpp.add_argument("--properties", type=Path, required=True, help="bounded.yaml: k, properties, replay")
    tpp.add_argument("--k", type=int, help="trace length bound (default: the file's k)")
    tpp.add_argument("--timeout", type=int, default=110, help="solver seconds per property (all its queries)")
    tpp.set_defaults(func=_temporal_prove)


def _add_report_parsers(sub: Any) -> None:
    rp = sub.add_parser("report", help="verify, translate and write the audit report bundle")
    rp.add_argument("--config", type=Path, required=True, help="authztools.yaml")
    rp.add_argument("--out", type=Path, required=True, help="bundle directory")
    rp.add_argument(
        "--profile", choices=["dev", "release"], default="dev", help="release signs the report with cosign"
    )
    rp.add_argument(
        "--signing-key", help="release: cosign key file or KMS URI (default: signing.key, else keyless)"
    )
    rp.set_defaults(func=_report)
    gg = sub.add_parser("google", help="read-only checks against Google Cloud (Agent Gateway target)")
    ggs = gg.add_subparsers(dest="google_command", required=True)
    tok = {
        "default": "GOOGLE_OAUTH_ACCESS_TOKEN",
        "help": "environment variable holding an OAuth access token",
    }
    gp = ggs.add_parser(
        "preflight", help="before apply: access policy bindings allowed, binding limit not reached"
    )
    gp.add_argument(
        "--config", type=Path, required=True, help="google.yaml (parent must be projects/<number>)"
    )
    gp.add_argument("--access-token-env", **tok)
    gp.set_defaults(func=_google_preflight)
    gd = ggs.add_parser(
        "drift", help="compare deployed access policies, bindings and egressor grants with the plan"
    )
    _add_source_args(gd)
    gd.add_argument("--config", type=Path, required=True, help="google.yaml")
    gd.add_argument("--access-token-env", **tok)
    gd.add_argument("--json", type=Path, help="write the drift as JSON")
    gd.set_defaults(func=_google_drift)

    cf = sub.add_parser("config", help="print the validated paths of an authztools.yaml as JSON (for CI)")
    cf.add_argument("--config", type=Path, required=True, help="authztools.yaml")
    cf.add_argument("--target", help="also print this target as `target`; exit 2 if it does not exist")
    cf.add_argument(
        "--kind",
        choices=["agentcore", "google", "keto", "lakeformation", "lakehouse-abac"],
        help="require this kind",
    )
    cf.set_defaults(func=_config)

    df = sub.add_parser("diff", help="access diff between two report bundles: grants gained and lost (G6)")
    df.add_argument("--base", type=Path, required=True, help="bundle (or report.json) before the change")
    df.add_argument("--head", type=Path, required=True, help="bundle (or report.json) after the change")
    df.add_argument("--json", type=Path, help="write the diff as JSON (access-diff schema)")
    df.add_argument("--markdown", type=Path, help="also write the Markdown to this file")
    df.add_argument("--max-rows", type=int, default=200, help="rows per Markdown table (JSON is complete)")
    df.set_defaults(func=_diff)

    at = sub.add_parser("attestation", help="the signed attestation of an audit report bundle")
    ats = at.add_subparsers(dest="attestation_command", required=True)
    av = ats.add_parser("verify", help="check report.intoto.jsonl: signature, subject digests, predicate")
    av.add_argument("--bundle", type=Path, required=True, help="report bundle directory")
    av.add_argument("--key", help="public key file or KMS URI (key-signed reports)")
    av.add_argument("--certificate-identity", help="expected signer identity (keyless reports)")
    av.add_argument("--certificate-oidc-issuer", help="expected OIDC issuer (keyless reports)")
    av.add_argument(
        "--certificate-identity-regexp",
        help="expected signer identity as an RE2 regexp (instead of --certificate-identity)",
    )
    av.add_argument(
        "--certificate-github-workflow-repository",
        help="expected caller repository, owner/name (reports signed by a reusable workflow)",
    )
    av.add_argument(
        "--certificate-github-workflow-ref",
        help="expected caller ref, e.g. refs/heads/main (reports signed by a reusable workflow)",
    )
    av.add_argument(
        "--subject",
        type=Path,
        action="append",
        default=[],
        metavar="PATH",
        help="a file that must be an attested subject (relative to the bundle; repeatable)",
    )
    av.add_argument(
        "--deployed",
        action="append",
        default=[],
        metavar="PATH[=SUBJECT]",
        help="a file outside the bundle, as it is about to be deployed, that must equal an attested "
        "subject: named, or found by path suffix (tenants/sales.abac.auto.tfvars.json); repeatable",
    )
    av.set_defaults(func=_verify_attestation)


def _add_lakehouse_parser(trs: Any) -> None:
    lh = trs.add_parser(
        "lakehouse-abac",
        help="terraform-aws-lakehouse: tenant attribute_mappings (tfvars JSON), no Lake Formation resources",
    )
    _add_source_args(lh)
    lh.add_argument(
        "--config", type=Path, required=True, help="lakehouse.yaml: tenant, labels, session tags, method"
    )
    lh.add_argument(
        "--out", type=Path, required=True, help="directory for lakehouse-plan.json, the tfvars and the model"
    )
    lh.add_argument("--no-proof", action="store_true", help="skip the I6 proof and the completeness check")
    lh.add_argument(
        "--account-state",
        type=Path,
        help="grants outside the plan (personas, row filters, other mappings), proved with the mappings",
    )
    lh.set_defaults(func=_translate_lakehouse)


def _add_lakehouse_tools(sub: Any) -> None:
    lk = sub.add_parser("lakehouse", help="terraform-aws-lakehouse accounts: account state and drift")
    lks = lk.add_subparsers(dest="lakehouse_command", required=True)
    st = lks.add_parser(
        "account-state", help="write the account state from the module's tenants input and outputs"
    )
    st.add_argument("--tenant", required=True)
    st.add_argument(
        "--tenants", type=Path, required=True, help="JSON: the module's `tenants` value or a tfvars file"
    )
    st.add_argument(
        "--attribute-mappings",
        type=Path,
        help="JSON: the module's attribute_mappings output (`terraform output -json` works)",
    )
    st.add_argument(
        "--plan", type=Path, help="lakehouse-plan.json: its mappings, deployed unchanged, are left out"
    )
    st.add_argument(
        "--platform-principal", action="append", default=[], metavar="ARN",
        help="a principal whose grants are the platform's own (reconciler, data access, admins); repeatable",
    )  # fmt: skip
    st.add_argument("--out", type=Path, required=True)
    st.set_defaults(func=_lakehouse_account_state)
    dr = lks.add_parser(
        "drift", help="classify live Lake Formation grants against the plan and account state"
    )
    dr.add_argument("--plan", type=Path, required=True, help="lakehouse-plan.json (or its directory)")
    dr.add_argument(
        "--permissions", type=Path, required=True,
        help="JSON: `aws lakeformation list-permissions` output, listed by the tenant's resources",
    )  # fmt: skip
    dr.add_argument("--account-state", type=Path, help="the account state the plan was proved with")
    dr.add_argument("--json", type=Path, help="write the drift as JSON")
    dr.set_defaults(func=_lakehouse_drift)
    de = lks.add_parser("desired", help="write the mappings the reconciler's desired.json must carry")
    de.add_argument("--plan", type=Path, required=True, help="lakehouse-plan.json (or its directory)")
    de.add_argument("--account-state", type=Path, help="its native mappings are carried too")
    de.add_argument("--out", type=Path, required=True)
    de.set_defaults(func=_lakehouse_desired)
    cd = lks.add_parser(
        "check-desired", help="check a module-rendered desired.json against the proved mappings"
    )
    cd.add_argument("--plan", type=Path, required=True, help="lakehouse-plan.json (or its directory)")
    cd.add_argument("--desired", type=Path, required=True)
    cd.add_argument("--account-state", type=Path)
    cd.set_defaults(func=_lakehouse_check_desired)


def _lakehouse_desired(args: argparse.Namespace) -> int:
    from authztools.translate.lakehouse.reconciler import desired_from_plan  # noqa: PLC0415

    plan = json.loads(_plan_file(args.plan).read_text())
    acct = _load_yaml_doc(args.account_state)
    doc = desired_from_plan(plan, acct)
    args.out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print(f"wrote {args.out}: {len(doc['mappings'])} native_grant mappings for tenant {doc['tenant']}")
    return 0


def _lakehouse_check_desired(args: argparse.Namespace) -> int:
    from authztools.translate.lakehouse.reconciler import check_desired  # noqa: PLC0415

    try:
        problems = check_desired(
            json.loads(args.desired.read_text()),
            json.loads(_plan_file(args.plan).read_text()),
            _load_yaml_doc(args.account_state),
        )
    except (OSError, json.JSONDecodeError) as e:
        print(f"authztools: check-desired refused: {e}", file=sys.stderr)
        return EXIT_REFUSED
    for pr in problems:
        print(f"  {pr}")
    print("desired.json matches the proved mappings" if not problems else f"{len(problems)} problems")
    return 0 if not problems else EXIT_UNSOUND


def _load_yaml_doc(p: Path | None) -> dict[str, Any] | None:
    if p is None:
        return None
    import yaml  # noqa: PLC0415

    doc: object = yaml.safe_load(p.read_text())
    return cast("dict[str, Any]", doc) if isinstance(doc, dict) else None


def _lakehouse_account_state(args: argparse.Namespace) -> int:
    from authztools.translate.lakehouse.account import dump, from_module  # noqa: PLC0415
    from authztools.translate.lakehouse.config import LakehouseError  # noqa: PLC0415

    try:
        generated = None
        if args.plan:
            plan = json.loads(_plan_file(args.plan).read_text())
            generated = {m["name"]: m for m in plan.get("mappings", [])}
        doc = from_module(
            args.tenant,
            json.loads(args.tenants.read_text()),
            json.loads(args.attribute_mappings.read_text()) if args.attribute_mappings else None,
            generated,
            args.platform_principal,
        )
    except (LakehouseError, OSError, json.JSONDecodeError) as e:
        print(f"authztools: lakehouse account state refused: {e}", file=sys.stderr)
        return EXIT_REFUSED
    args.out.write_text(dump(doc))
    n = sum(len(doc.get(k) or []) for k in doc if k not in ("format", "tenant"))
    print(f"wrote {args.out}: {n} grants outside the plan for tenant {args.tenant}")
    return 0


def _plan_file(p: Path) -> Path:
    return p / "lakehouse-plan.json" if p.is_dir() else p


def _lakehouse_drift(args: argparse.Namespace) -> int:
    from authztools.translate.lakehouse.account import load_account  # noqa: PLC0415
    from authztools.translate.lakehouse.config import LakehouseError  # noqa: PLC0415
    from authztools.translate.lakehouse.drift import drift, load_permissions  # noqa: PLC0415

    try:
        plan = json.loads(_plan_file(args.plan).read_text())
        account = load_account(args.account_state.read_text()) if args.account_state else None
        r = drift(load_permissions(json.loads(args.permissions.read_text())), plan, account)
    except (LakehouseError, OSError, json.JSONDecodeError) as e:
        print(f"authztools: lakehouse drift refused: {e}", file=sys.stderr)
        return EXIT_REFUSED
    failing = [i for i in r.items if i.fails_open]
    print(
        f"Lakehouse drift for tenant {plan.get('tenant')}: {r.owned} reconciler grants owned, "
        f"{r.declared} declared, {len(r.items)} differences, {len(failing)} fail open"
    )
    for i in r.items:
        tag = "FAIL-OPEN" if i.fails_open else "drift"
        print(f"  {tag} {i.kind}: {i.detail.get('principal')} {i.detail.get('permissions', '')}")
    for n in r.not_checked:
        print(f"  not checked: {n}")
    if args.json:
        args.json.write_text(json.dumps(r.to_json(), indent=2) + "\n")
    return 0 if r.passed else EXIT_UNSOUND


def _add_lint_parsers(sub: Any) -> None:
    li = sub.add_parser("lint", help="lint policy sources")
    lis = li.add_subparsers(dest="lint_target", required=True)
    lc = lis.add_parser("cedar", help="Cedar source policies: the analyzable fragment and structural rules")
    lc.add_argument("--schema", type=Path, required=True)
    lc.add_argument("--policies", type=Path, required=True)
    lc.add_argument(
        "--entities", type=Path, help="Cedar entities JSON: also lint rank attributes in the data"
    )
    lc.add_argument(
        "--rank", type=_rank, action="append", metavar="ATTR=LOW..HIGH", help="a rank attribute (repeatable)"
    )
    lc.add_argument("--tool-group", help="the action group whose members are agent tools")
    lc.add_argument(
        "--lakeformation-config",
        type=Path,
        help="Lake Formation target config: with role_type, check session-tag provenance (L8)",
    )
    lc.set_defaults(func=_lint_cedar)
    ld = lis.add_parser("dogwood", help="the restricted Dogwood temporal profile (.dw)")
    ld.add_argument("files", type=Path, nargs="+")
    ld.add_argument("-v", "--verbose", action="store_true", help="also print info findings")
    ld.set_defaults(func=_lint_dogwood)
    la = lis.add_parser(
        "agentcore-bounds", help="AgentCore policies: number-argument bounds must be rounding-safe (8b.11)"
    )
    la.add_argument("files", type=Path, nargs="+", help="AgentCore Cedar policy files")
    la.add_argument(
        "--exact", action="append", metavar="PARAM", help="a parameter declared exact (repeatable)"
    )
    la.set_defaults(func=_lint_agentcore_bounds)
    lr = lis.add_parser("rebac", help="relationship snapshot against declared userset rewrites")
    lr.add_argument("--schema", type=Path, required=True)
    lr.add_argument("--entities", type=Path, required=True)
    lr.add_argument("--declarations", type=Path, required=True, help="rebac.yaml: userset rewrites")
    lr.add_argument(
        "--materialise",
        type=Path,
        metavar="OUT",
        help="the input has no derived edges yet: lint it, then write it with the derived edges to OUT",
    )
    lr.set_defaults(func=_lint_rebac)


def _add_keto_parsers(sub: Any) -> None:
    kg = sub.add_parser("keto", help="live checks against Ory Keto")
    kgs = kg.add_subparsers(dest="keto_command", required=True)
    kd = kgs.add_parser(
        "diff", help="serve the translation on a local Keto; compare every snapshot request with Cedar"
    )
    _add_source_args(kd)
    kd.add_argument("--json", type=Path, help="write the full result as JSON")
    kd.set_defaults(func=_keto_diff)
    kr = kgs.add_parser(
        "drift", help="compare a running Keto's tuples with a fresh translation of the snapshot"
    )
    _add_source_args(kr)
    kr.add_argument("--read-url", required=True, help="Keto read API, e.g. http://keto:4466")
    kr.add_argument("--json", type=Path, help="write the full result as JSON")
    kr.set_defaults(func=_keto_drift)
    kv = kgs.add_parser(
        "verify-live",
        help="ask a running Keto every snapshot request; its answers must match the attested OPL and tuples",
    )
    _add_source_args(kv)
    kv.add_argument("--read-url", required=True, help="Keto read API, e.g. http://keto:4466")
    kv.add_argument("--json", type=Path, help="write the result as JSON")
    kv.set_defaults(func=_keto_verify_live)
    acc_help = "accept a finding that a control outside the tool mitigates (only KETO-WRITE-EXPOSED)"
    kc = kgs.add_parser("check-config", help="check a deployed keto.yml: strict mode, read depth, write API")
    _add_source_args(kc)
    kc.add_argument("--config", type=Path, required=True, help="the keto.yml the server runs with")
    kc.add_argument("--accept", action="append", metavar="CODE", help=acc_help)
    kc.set_defaults(func=_keto_check_config)
    ka = kgs.add_parser("apply", help="preflight a running Keto, then make its tuples match the translation")
    _add_source_args(ka)
    ka.add_argument("--config", type=Path, required=True, help="the keto.yml the server runs with")
    ka.add_argument("--read-url", required=True)
    ka.add_argument("--write-url", required=True)
    ka.add_argument(
        "--exposed-url",
        action="append",
        metavar="URL",
        help="client-facing Keto URL where the write API must not answer (repeatable)",
    )
    ka.add_argument("--accept", action="append", metavar="CODE", help=acc_help)
    ka.add_argument("--dry-run", action="store_true", help="print the plan, change nothing")
    ka.set_defaults(func=_keto_apply)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except ToolchainError as e:
        print(f"authztools: {e}", file=sys.stderr)
        return EXIT_TOOLCHAIN


if __name__ == "__main__":
    sys.exit(main())

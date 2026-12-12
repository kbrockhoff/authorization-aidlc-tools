"""`authztools` command line."""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from authztools import __version__
from authztools.toolchain import CORE, Toolchain, ToolchainError, ToolNotFoundError

EXIT_UNSOUND = 1
EXIT_REFUSED = 2
EXIT_TOOLCHAIN = 3


def _toolchain(args: argparse.Namespace) -> int:
    del args
    info = list(Toolchain.discover().info())
    with contextlib.suppress(ToolNotFoundError):  # optional; a wrong version still fails
        info += Toolchain.discover(["keto"]).info()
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
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except ToolchainError as e:
        print(f"authztools: {e}", file=sys.stderr)
        return EXIT_TOOLCHAIN


if __name__ == "__main__":
    sys.exit(main())

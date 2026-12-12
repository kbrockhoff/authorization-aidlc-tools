"""`authztools` command line."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from authztools import __version__
from authztools.toolchain import Toolchain, ToolchainError

EXIT_UNSOUND = 1
EXIT_REFUSED = 2
EXIT_TOOLCHAIN = 3


def _toolchain(args: argparse.Namespace) -> int:
    del args
    tc = Toolchain.discover()
    print(json.dumps({"toolchain": [asdict(t) for t in tc.info()]}, indent=2))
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


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="authztools", description=__doc__)
    p.add_argument("--version", action="version", version=f"authztools {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    t = sub.add_parser("toolchain", help="check the pinned cedar/cvc5/dogwood and print versions and digests")
    t.set_defaults(func=_toolchain)
    tr = sub.add_parser("translate", help="translate a Cedar policy to an enforcement target")
    trs = tr.add_subparsers(dest="target", required=True)
    k = trs.add_parser("keto", help="Ory Keto: OPL namespaces, relation tuples, keto.yml")
    k.add_argument("--schema", type=Path, required=True)
    k.add_argument("--policies", type=Path, required=True)
    k.add_argument("--entities", type=Path, required=True, help="Cedar entities JSON (relationship snapshot)")
    k.add_argument("--out", type=Path, required=True)
    k.add_argument("--no-proof", action="store_true", help="skip the SymCC I6 soundness proof")
    k.set_defaults(func=_translate_keto)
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

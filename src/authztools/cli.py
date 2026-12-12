"""`authztools` command line."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict

from authztools import __version__
from authztools.toolchain import Toolchain, ToolchainError

EXIT_TOOLCHAIN = 3


def _toolchain(args: argparse.Namespace) -> int:
    del args
    tc = Toolchain.discover()
    print(json.dumps({"toolchain": [asdict(t) for t in tc.info()]}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="authztools", description=__doc__)
    p.add_argument("--version", action="version", version=f"authztools {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    t = sub.add_parser("toolchain", help="check the pinned cedar/cvc5/dogwood and print versions and digests")
    t.set_defaults(func=_toolchain)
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

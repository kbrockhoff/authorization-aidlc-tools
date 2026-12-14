"""Typed wrapper over the pinned `cvc5` binary for direct SMT-LIB queries
(authztools-0p7: bounded-trace encodings). SymCC drives cvc5 itself; this
is for encodings authztools generates.

A query is SMT-LIB v2 text without `(check-sat)`; the adapter appends it and
asks cvc5 to dump the model when the result is `sat`. Only `sat` with a
model, `unsat`, or a timeout (`unknown`) are results; anything else raises.
"""

from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from authztools.toolchain.errors import InputRejectedError, ToolOutputError
from authztools.toolchain.runner import Completed, Runner

_DEFINE = re.compile(r"^\(define-fun (\S+) \(\) (Int|Bool) (.+)\)$")
_NEG = re.compile(r"^\(- (\d+)\)$")


@dataclass(frozen=True)
class SmtResult:
    status: str  # sat | unsat | unknown
    model: dict[str, int | bool] = field(default_factory=dict[str, int | bool])  # sat only
    seconds: float = 0.0


def _value(sort: str, text: str) -> int | bool:
    if sort == "Bool":
        if text not in ("true", "false"):
            raise ToolOutputError(f"unrecognised Bool value {text!r}")
        return text == "true"
    m = _NEG.match(text)
    if m:
        return -int(m.group(1))
    if not text.isdigit():
        raise ToolOutputError(f"unrecognised Int value {text!r}")
    return int(text)


def parse_check(c: Completed) -> SmtResult:
    lines = [ln.strip() for ln in c.stdout.splitlines() if ln.strip()]
    if c.timed_out or (c.returncode != 0 and "interrupted by timeout" in f"{c.stdout}{c.stderr}"):
        return SmtResult("unknown", seconds=c.seconds)
    if c.returncode != 0:
        msg = re.sub(r"\S*/query\.smt2", "query.smt2", (c.stdout + c.stderr).strip())[:400]
        cls = InputRejectedError if "(error" in msg else ToolOutputError
        raise cls(f"cvc5 exited {c.returncode}: {msg}")
    if lines == ["unsat"]:
        return SmtResult("unsat", seconds=c.seconds)
    if lines == ["unknown"]:
        return SmtResult("unknown", seconds=c.seconds)
    if len(lines) >= 3 and lines[0] == "sat" and lines[1] == "(" and lines[-1] == ")":
        model: dict[str, int | bool] = {}
        for ln in lines[2:-1]:
            m = _DEFINE.match(ln)
            if m is None:
                raise ToolOutputError(f"unrecognised cvc5 model line {ln[:200]!r}")
            model[m.group(1)] = _value(m.group(2), m.group(3))
        return SmtResult("sat", model, c.seconds)
    raise ToolOutputError(f"unrecognised cvc5 output: {c.stdout.strip()[:300]!r}")


class Cvc5Cli:
    """Construct through `authztools.toolchain.Toolchain`, which has checked the version."""

    def __init__(self, cvc5: Path, runner: Runner, timeout: float) -> None:
        self._cvc5 = str(cvc5)
        self._run = runner
        self._timeout = timeout

    def check(self, smt: str, *, timeout_ms: int = 60_000) -> SmtResult:
        """`(check-sat)` on `smt`; the model (every declared Int/Bool constant) when sat."""
        with tempfile.TemporaryDirectory(prefix="authztools-") as d:
            f = Path(d) / "query.smt2"
            f.write_text(smt.rstrip() + "\n(check-sat)\n")
            c = self._run(
                [
                    self._cvc5,
                    "--lang=smt2",
                    "--produce-models",
                    "--dump-models",
                    f"--tlimit={timeout_ms}",
                    str(f),
                ],
                timeout=self._timeout,
            )
        return parse_check(c)

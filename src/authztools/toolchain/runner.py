"""The one place that spawns external processes."""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class Completed:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    seconds: float = 0.0
    timed_out: bool = False


class Runner(Protocol):
    def __call__(self, argv: Sequence[str], *, timeout: float | None) -> Completed: ...


def subprocess_runner(argv: Sequence[str], *, timeout: float | None) -> Completed:
    """Run argv (never through a shell) and capture text output."""
    env = dict(os.environ)
    env["NO_COLOR"] = "1"
    env.pop("CEDAR_ERROR_FORMAT", None)  # the adapter passes -f explicitly
    t0 = time.monotonic()
    try:
        r = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
            stdin=subprocess.DEVNULL,  # a tool that prompts (a key password) fails instead of hanging
        )
    except subprocess.TimeoutExpired as e:
        return Completed(
            argv=tuple(argv),
            returncode=-1,
            stdout=_text(e.stdout),
            stderr=_text(e.stderr),
            seconds=time.monotonic() - t0,
            timed_out=True,
        )
    return Completed(
        argv=tuple(argv),
        returncode=r.returncode,
        stdout=r.stdout,
        stderr=r.stderr,
        seconds=time.monotonic() - t0,
    )


def _text(b: bytes | str | None) -> str:
    if b is None:
        return ""
    return b if isinstance(b, str) else b.decode(errors="replace")


def start_process(argv: Sequence[str], *, cwd: str, log_path: str) -> subprocess.Popen[bytes]:
    """Start a long-running process (a server), output to `log_path`. Never through a shell."""
    env = dict(os.environ)
    env["NO_COLOR"] = "1"
    with open(log_path, "wb") as log:  # noqa: PTH123 - the child keeps its own handle
        return subprocess.Popen(list(argv), cwd=cwd, stdout=log, stderr=subprocess.STDOUT, env=env)

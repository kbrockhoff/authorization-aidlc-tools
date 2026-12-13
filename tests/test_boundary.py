"""ADR-0003: the toolchain adapter is the only boundary to external tools."""

from __future__ import annotations

import re

from golden_cases import REPO

SRC = REPO / "src" / "authztools"
ALLOWED = {SRC / "toolchain" / "runner.py"}
SPAWN = re.compile(
    r"\b(subprocess|os\.system|os\.popen|os\.exec\w*|os\.spawn\w*|asyncio\.create_subprocess_\w+)\b"
)


def test_only_the_runner_spawns_processes() -> None:
    offenders = [
        str(p.relative_to(REPO))
        for p in sorted(SRC.rglob("*.py"))
        if p not in ALLOWED and SPAWN.search(p.read_text())
    ]
    assert offenders == [], "spawn external tools only through authztools.toolchain"

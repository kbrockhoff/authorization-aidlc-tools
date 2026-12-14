"""Golden tests pinning the CLI output formats (see golden_cases.py)."""

from __future__ import annotations

from typing import Any

import pytest

from authztools.toolchain import CORE, PINS, Toolchain, ToolInfo
from golden_cases import (
    CASES,
    FAKE_TOOLS,
    GOLDEN_DIR,
    ReplayRunner,
    load_golden,
    run_case,
)


def _replay_toolchain(calls: list[dict[str, Any]]) -> tuple[Toolchain, ReplayRunner]:
    runner = ReplayRunner(calls)
    names = [*CORE, "cosign"]
    tools = {n: ToolInfo(name=n, version=PINS[n].version, path=FAKE_TOOLS[n], sha256="0" * 64) for n in names}
    return Toolchain(tools, runner=runner), runner


def test_every_case_has_a_golden_file() -> None:
    recorded = {p.stem for p in GOLDEN_DIR.glob("*.json")}
    assert recorded == set(CASES), "run tests/regenerate_golden.py for new cases; delete stale files"


@pytest.mark.parametrize("name", sorted(CASES))
def test_golden_replay(name: str) -> None:
    golden = load_golden(name)
    tc, runner = _replay_toolchain(golden["calls"])
    assert run_case(CASES[name], tc) == golden["result"]
    assert runner.calls == [], "adapter made fewer calls than recorded"


@pytest.mark.toolchain
@pytest.mark.parametrize("name", sorted(CASES))
@pytest.mark.usefixtures("at_repo_root")
def test_golden_live(name: str, request: pytest.FixtureRequest) -> None:
    tc: Toolchain = request.getfixturevalue("cosign_toolchain" if name.startswith("cosign_") else "toolchain")
    assert run_case(CASES[name], tc) == load_golden(name)["result"]

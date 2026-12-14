from __future__ import annotations

import os
from collections.abc import Iterator

import pytest

from authztools.toolchain import CORE, Toolchain, ToolchainError
from golden_cases import REPO

REQUIRE_ENV = "AUTHZTOOLS_REQUIRE_TOOLCHAIN"


@pytest.fixture(scope="session")
def toolchain() -> Toolchain:
    """The real pinned toolchain. Skips when absent, unless
    AUTHZTOOLS_REQUIRE_TOOLCHAIN=1 (CI), where absence is a failure."""
    try:
        return Toolchain.discover(search_from=REPO)
    except ToolchainError as e:
        if os.environ.get(REQUIRE_ENV) == "1":
            pytest.fail(f"pinned toolchain required but unavailable: {e}")
        pytest.skip(f"pinned toolchain unavailable: {e}")


@pytest.fixture(scope="session")
def keto_toolchain() -> Toolchain:
    """The pinned toolchain plus Ory Keto, with the same skip/fail rule."""
    try:
        return Toolchain.discover([*CORE, "keto"], search_from=REPO)
    except ToolchainError as e:
        if os.environ.get(REQUIRE_ENV) == "1":
            pytest.fail(f"pinned toolchain (with keto) required but unavailable: {e}")
        pytest.skip(f"pinned toolchain with keto unavailable: {e}")


@pytest.fixture(scope="session")
def cosign_toolchain() -> Toolchain:
    """The pinned toolchain plus cosign, with the same skip/fail rule."""
    try:
        return Toolchain.discover([*CORE, "cosign"], search_from=REPO)
    except ToolchainError as e:
        if os.environ.get(REQUIRE_ENV) == "1":
            pytest.fail(f"pinned toolchain (with cosign) required but unavailable: {e}")
        pytest.skip(f"pinned toolchain with cosign unavailable: {e}")


@pytest.fixture
def at_repo_root(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Golden cases use paths relative to the repo root."""
    monkeypatch.chdir(REPO)
    yield

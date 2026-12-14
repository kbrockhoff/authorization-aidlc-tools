"""Toolchain adapter (ADR-0003): the only module that runs `cedar`,
`cvc5`, `dogwood`, `keto` and `cosign`.

    tc = Toolchain.discover()          # checks versions; raises on mismatch
    r = tc.cedar.implies(env, schema, policies, envelope)
    if r.status is ProofStatus.PROVED: ...

Results are typed (`results.py`). Unrecognised output is an `error`
result or a `ToolOutputError`, never a pass.
"""

from __future__ import annotations

from collections.abc import Generator, Iterable
from contextlib import contextmanager
from pathlib import Path

from authztools.toolchain.cedar import CedarCli, Env
from authztools.toolchain.cosign import CosignCli, VerifyResult
from authztools.toolchain.cvc5 import Cvc5Cli, SmtResult
from authztools.toolchain.discover import discover
from authztools.toolchain.dogwood import DogwoodCli
from authztools.toolchain.errors import (
    InputRejectedError,
    ToolchainError,
    ToolNotFoundError,
    ToolOutputError,
    ToolVersionError,
)
from authztools.toolchain.keto import CheckResult, KetoCheck, KetoClient, serve
from authztools.toolchain.pins import CORE, PINS
from authztools.toolchain.results import (
    AuthorizeResult,
    CexEntity,
    Counterexample,
    Decision,
    Diagnostic,
    DogwoodParseResult,
    LowerResult,
    ProofResult,
    ProofStatus,
    ReplayVerdict,
    Residual,
    ToolInfo,
    TpeResult,
    ValidateResult,
)
from authztools.toolchain.runner import Completed, Runner, subprocess_runner

DEFAULT_TIMEOUT = 120.0


class Toolchain:
    def __init__(
        self, tools: dict[str, ToolInfo], runner: Runner = subprocess_runner, timeout: float = DEFAULT_TIMEOUT
    ) -> None:
        self._tools = dict(tools)
        self._runner = runner
        self._timeout = timeout

    @classmethod
    def discover(
        cls,
        names: Iterable[str] = CORE,
        *,
        runner: Runner = subprocess_runner,
        search_from: Path | None = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> Toolchain:
        """Locate the tools and check each against its pin.

        Raises `ToolNotFoundError` or `ToolVersionError`; there is no way
        to run with an unpinned binary.
        """
        return cls(discover(names, runner, search_from), runner=runner, timeout=timeout)

    def info(self) -> tuple[ToolInfo, ...]:
        return tuple(self._tools[n] for n in PINS if n in self._tools)

    def _path(self, name: str) -> Path:
        if name not in self._tools:
            raise ToolNotFoundError(f"{name} was not discovered for this toolchain")
        return Path(self._tools[name].path)

    @property
    def cedar(self) -> CedarCli:
        return CedarCli(self._path("cedar"), self._path("cvc5"), self._runner, self._timeout)

    @property
    def cosign(self) -> CosignCli:
        """Needs `cosign` discovered (`Toolchain.discover([*CORE, "cosign"])`)."""
        return CosignCli(self._path("cosign"), self._runner, self._timeout)

    @property
    def cvc5(self) -> Cvc5Cli:
        """Direct SMT-LIB queries (bounded-trace encodings); SymCC calls cvc5 itself."""
        return Cvc5Cli(self._path("cvc5"), self._runner, self._timeout)

    @property
    def dogwood(self) -> DogwoodCli:
        return DogwoodCli(self._path("dogwood"), self._runner, self._timeout)

    @contextmanager
    def keto_server(self, config_yml: str, opl: str, namespaces: Iterable[str]) -> Generator[KetoClient]:
        """A local `keto serve` with this config and OPL (needs `keto` discovered)."""
        with serve(self._path("keto"), config_yml, opl, namespaces) as client:
            yield client


__all__ = [
    "CORE",
    "PINS",
    "AuthorizeResult",
    "CedarCli",
    "CexEntity",
    "CheckResult",
    "Completed",
    "CosignCli",
    "Counterexample",
    "Cvc5Cli",
    "Decision",
    "Diagnostic",
    "DogwoodCli",
    "DogwoodParseResult",
    "Env",
    "InputRejectedError",
    "KetoCheck",
    "KetoClient",
    "LowerResult",
    "ProofResult",
    "ProofStatus",
    "ReplayVerdict",
    "Residual",
    "Runner",
    "SmtResult",
    "ToolInfo",
    "ToolNotFoundError",
    "ToolOutputError",
    "ToolVersionError",
    "Toolchain",
    "ToolchainError",
    "TpeResult",
    "ValidateResult",
    "VerifyResult",
    "subprocess_runner",
]

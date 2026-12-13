"""Exceptions raised by the toolchain adapter."""

from __future__ import annotations

from authztools.toolchain.results import Diagnostic


class ToolchainError(Exception):
    """Base class. Never caught and turned into a pass."""


class ToolNotFoundError(ToolchainError):
    pass


class ToolVersionError(ToolchainError):
    """A tool's version (or build features) does not match the pin."""


class ToolOutputError(ToolchainError):
    """The tool printed something the adapter does not recognise, or failed."""

    def __init__(self, message: str, diagnostics: tuple[Diagnostic, ...] = ()) -> None:
        super().__init__(message)
        self.diagnostics = diagnostics


class InputRejectedError(ToolOutputError):
    """The tool ran and rejected the input (syntax error, bad schema, ...)."""

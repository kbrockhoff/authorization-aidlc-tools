"""Typed results returned by the toolchain adapter.

The adapter never hands raw tool text to the rest of the package. Every
call returns one of these, or raises `ToolchainError`. Anything the
parsers do not recognise becomes an `error` status: the adapter fails closed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class ProofStatus(StrEnum):
    """Outcome of one SymCC query."""

    PROVED = "proved"
    REFUTED = "refuted"
    UNKNOWN = "unknown"  # solver gave up / timed out; never a pass
    ERROR = "error"  # tool failed or printed something we do not recognise


class Decision(StrEnum):
    """Outcome of `authorize` (ALLOW/DENY) or `tpe` (also UNKNOWN)."""

    ALLOW = "allow"
    DENY = "deny"
    UNKNOWN = "unknown"  # TPE only: the decision depends on unknown inputs
    ERROR = "error"


@dataclass(frozen=True)
class Diagnostic:
    """One diagnostic from a tool's machine-readable error output."""

    message: str
    severity: str = "error"
    causes: tuple[str, ...] = ()
    help: str | None = None
    related: tuple[Diagnostic, ...] = ()

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> Diagnostic:
        return cls(
            message=str(d.get("message", "")),
            severity=str(d.get("severity", "error")),
            causes=tuple(str(c) for c in d.get("causes", [])),
            help=d.get("help"),
            related=tuple(cls.from_json(r) for r in d.get("related", [])),
        )

    def flatten(self) -> list[str]:
        """All messages, causes first-level and related, for display."""
        out = [self.message, *self.causes]
        for r in self.related:
            out.extend(r.flatten())
        return out


@dataclass(frozen=True)
class CexEntity:
    """One entity of a counterexample. `body` holds the attribute lines
    verbatim; structured attribute values are a later concern (5di)."""

    uid: str
    parents: tuple[str, ...] = ()
    body: tuple[str, ...] = ()


@dataclass(frozen=True)
class Counterexample:
    principal: str
    action: str
    resource: str
    context: str
    entities: tuple[CexEntity, ...]  # sorted by uid; tool order is not stable

    def entity(self, uid: str) -> CexEntity | None:
        return next((e for e in self.entities if e.uid == uid), None)


@dataclass(frozen=True)
class ProofResult:
    """One SymCC query over one request environment."""

    query: str  # symcc subcommand, e.g. "implies"
    env: tuple[str, str, str]  # (principal type, action uid, resource type)
    status: ProofStatus
    counterexample: Counterexample | None = None
    diagnostics: tuple[Diagnostic, ...] = ()
    seconds: float = 0.0

    @property
    def passed(self) -> bool:
        return self.status is ProofStatus.PROVED


@dataclass(frozen=True)
class AuthorizeResult:
    decision: Decision
    determining_policies: tuple[str, ...] = ()
    evaluation_errors: tuple[str, ...] = ()  # "error while evaluating policy ..." lines
    diagnostics: tuple[Diagnostic, ...] = ()


@dataclass(frozen=True)
class Residual:
    """One residual policy from TPE. `condition` is Cedar expression text."""

    policy_id: str
    effect: str  # "permit" | "forbid"
    condition: str
    annotations: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class TpeResult:
    decision: Decision
    residuals: tuple[Residual, ...] = ()  # sorted by policy_id; tool order is not stable
    diagnostics: tuple[Diagnostic, ...] = ()

    def live_residuals(self) -> tuple[Residual, ...]:
        """Residuals whose condition is not literally `false`."""
        return tuple(r for r in self.residuals if r.condition.strip() != "false")


@dataclass(frozen=True)
class ValidateResult:
    valid: bool
    diagnostics: tuple[Diagnostic, ...] = ()


@dataclass(frozen=True)
class DogwoodParseResult:
    ok: bool
    policy_count: int = 0
    temporal_counts: tuple[int, ...] = ()
    diagnostics: tuple[Diagnostic, ...] = ()


@dataclass(frozen=True)
class ReplayVerdict:
    """One request decision from `dogwood replay` (the Lean-specified reference evaluator)."""

    index: int  # position among the trace's request events
    timestamp: int
    verdict: str  # allow | deny
    determining_rules: tuple[int, ...]  # policy positions in the source
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class LowerResult:
    cedar_policies: str
    cedar_schema: str
    cedar_schema_json: dict[str, Any]
    self_contained: bool
    temporal_fields: tuple[str, ...]
    provider_fields: tuple[str, ...]
    decision_kinds: tuple[str, ...]


@dataclass(frozen=True)
class ToolInfo:
    """Recorded in the audit report's `toolchain` section."""

    name: str
    version: str
    path: str
    sha256: str
    features: tuple[str, ...] = field(default=())

"""`dogwood` CLI (dogwood-cli 1.2.1), always with `--format json`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

from authztools.toolchain._json import as_object, as_str_list
from authztools.toolchain.cedar import parse_diagnostics
from authztools.toolchain.errors import InputRejectedError, ToolOutputError
from authztools.toolchain.results import DogwoodParseResult, LowerResult
from authztools.toolchain.runner import Completed, Runner

_LOWER_KEYS = {
    "cedar_policies",
    "cedar_schema",
    "cedar_schema_json",
    "self_contained",
    "temporal_fields",
    "provider_fields",
    "decision_kinds",
}
_INPUT_REJECTED = 2  # dogwood's exit code for parse / lowering / type errors


def _load_object(text: str, what: str) -> dict[str, Any]:
    try:
        d: Any = json.loads(text)
    except json.JSONDecodeError as e:
        raise ToolOutputError(f"{what} printed invalid JSON: {e}") from e
    obj = as_object(d)
    if obj is None:
        raise ToolOutputError(f"{what} printed JSON that is not an object")
    return obj


def _str_list(v: object, what: str) -> tuple[str, ...]:
    out = as_str_list(v)
    if out is None:
        raise ToolOutputError(f"{what} is not a list of strings")
    return out


def parse_check_parse(c: Completed) -> DogwoodParseResult:
    if c.timed_out:
        raise ToolOutputError("dogwood check-parse timed out")
    if c.returncode == _INPUT_REJECTED:
        diags = parse_diagnostics(c.stdout, c.stderr)
        if not diags:
            raise ToolOutputError("dogwood check-parse failed without diagnostics")
        return DogwoodParseResult(ok=False, diagnostics=diags)
    if c.returncode != 0:
        raise ToolOutputError(f"dogwood check-parse exited {c.returncode}", parse_diagnostics(c.stderr))
    d = _load_object(c.stdout, "dogwood check-parse")
    count, policies = d.get("policy_count"), d.get("policies")
    if not isinstance(count, int) or not isinstance(policies, list):
        raise ToolOutputError("dogwood check-parse JSON has unexpected shape")
    entries = [as_object(p) for p in cast("list[object]", policies)]
    if len(entries) != count:
        raise ToolOutputError("dogwood check-parse policy_count does not match policies")
    temporal: list[int] = []
    for p in entries:
        tc = p.get("temporal_count") if p is not None else None
        if not isinstance(tc, int):
            raise ToolOutputError("dogwood check-parse policy entry lacks temporal_count")
        temporal.append(tc)
    return DogwoodParseResult(ok=True, policy_count=count, temporal_counts=tuple(temporal))


def parse_lower(c: Completed) -> LowerResult:
    if c.timed_out:
        raise ToolOutputError("dogwood lower timed out")
    if c.returncode != 0:
        diags = parse_diagnostics(c.stderr, c.stdout)
        cls = InputRejectedError if c.returncode == _INPUT_REJECTED and diags else ToolOutputError
        msg = "; ".join(diags[0].flatten()) if diags else ""
        raise cls(f"dogwood lower exited {c.returncode}: {msg}", diags)
    d = _load_object(c.stdout, "dogwood lower")
    if set(d) != _LOWER_KEYS:
        raise ToolOutputError(f"dogwood lower JSON keys changed: {sorted(d)}")
    for k in ("cedar_policies", "cedar_schema", "cedar_schema_json"):
        if not isinstance(d[k], str):
            raise ToolOutputError(f"dogwood lower {k} is not a string")
    if not isinstance(d["self_contained"], bool):
        raise ToolOutputError("dogwood lower self_contained is not a bool")
    return LowerResult(
        cedar_policies=d["cedar_policies"],
        cedar_schema=d["cedar_schema"],
        cedar_schema_json=_load_object(d["cedar_schema_json"], "dogwood lower cedar_schema_json"),
        self_contained=d["self_contained"],
        temporal_fields=_str_list(d["temporal_fields"], "temporal_fields"),
        provider_fields=_str_list(d["provider_fields"], "provider_fields"),
        decision_kinds=_str_list(d["decision_kinds"], "decision_kinds"),
    )


class DogwoodCli:
    def __init__(self, dogwood: Path, runner: Runner, timeout: float) -> None:
        self._dogwood = str(dogwood)
        self._run = runner
        self._timeout = timeout

    def _call(self, *args: str) -> Completed:
        return self._run([self._dogwood, *args], timeout=self._timeout)

    def check_parse(self, policies: Path) -> DogwoodParseResult:
        return parse_check_parse(self._call("check-parse", "--format", "json", str(policies)))

    def lower(self, policies: Path, policy_schema: Path) -> LowerResult:
        """Lower Cedar+Dogwood to Cedar policies plus the augmented schema."""
        return parse_lower(
            self._call(
                "lower",
                "--format",
                "json",
                "--policy-schema",
                str(policy_schema),
                "--emit",
                "both",
                str(policies),
            )
        )

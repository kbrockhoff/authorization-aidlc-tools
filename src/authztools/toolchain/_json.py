"""Typed narrowing for JSON decoded from tool output."""

from __future__ import annotations

from typing import Any, cast


def as_object(v: object) -> dict[str, Any] | None:
    """`v` as a JSON object, or None if it is not one."""
    if not isinstance(v, dict):
        return None
    d = cast("dict[object, Any]", v)
    return {str(k): x for k, x in d.items()}


def as_str_list(v: object) -> tuple[str, ...] | None:
    """`v` as a list of strings, or None if it is not one."""
    if not isinstance(v, list):
        return None
    items = cast("list[object]", v)
    if not all(isinstance(x, str) for x in items):
        return None
    return tuple(cast("list[str]", items))

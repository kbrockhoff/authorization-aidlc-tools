"""Offline: Keto response parsing and live-diff request enumeration fail closed."""

from __future__ import annotations

from typing import Any

import pytest

from authztools.toolchain.keto import KetoCheck, _parse_check  # pyright: ignore[reportPrivateUsage]
from authztools.translate.keto.live import contexts
from authztools.translate.keto.model import TranslationError

MISSING = b'{"error":{"code":400,"status":"Bad Request","reason":"relation \\"view\\" does not exist"}}'


@pytest.mark.parametrize(
    ("status", "body", "outcome"),
    [
        (200, b'{"allowed":true}', KetoCheck.ALLOW),
        (200, b'{"allowed":false}', KetoCheck.DENY),
        (400, MISSING, KetoCheck.MISSING_RELATION),
        (200, b"{}", KetoCheck.ERROR),  # no verdict
        (200, b'{"allowed":"true"}', KetoCheck.ERROR),  # wrong type
        (200, b'{"allowed":true,"debug":1}', KetoCheck.ERROR),  # unexpected shape
        (403, b'{"allowed":false}', KetoCheck.ERROR),  # non-openapi status semantics
        (404, b'{"error":{"code":404}}', KetoCheck.ERROR),  # unknown namespace (OPL not loaded)
        (400, MISSING.replace(b"view", b"edit"), KetoCheck.ERROR),  # another relation's message
        (500, b"oops", KetoCheck.ERROR),
    ],
)
def test_check_response_parsing(status: int, body: bytes, outcome: KetoCheck) -> None:
    assert _parse_check(status, body, "view").outcome is outcome


def _schema(context: dict[str, Any] | None) -> dict[str, Any]:
    return {"": {"actions": {"a": {"appliesTo": {"context": context}}}}}


def test_contexts_enumerate_booleans() -> None:
    assert contexts(_schema(None), "a") == [{}]
    two = {
        "type": "Record",
        "attributes": {"mfa": {"type": "EntityOrCommon", "name": "Bool"}, "x": {"type": "Boolean"}},
    }
    assert contexts(_schema(two), "a") == [
        {"mfa": False, "x": False},
        {"mfa": False, "x": True},
        {"mfa": True, "x": False},
        {"mfa": True, "x": True},
    ]


@pytest.mark.parametrize(
    "attr",
    [
        {"type": "EntityOrCommon", "name": "Long"},
        {"type": "EntityOrCommon", "name": "Bool", "required": False},
    ],
)
def test_contexts_refuse_what_cannot_be_enumerated(attr: dict[str, Any]) -> None:
    with pytest.raises(TranslationError):
        contexts(_schema({"type": "Record", "attributes": {"v": attr}}), "a")

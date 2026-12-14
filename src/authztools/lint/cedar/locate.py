"""Source lines of Cedar policies, for located findings.

Cedar's JSON AST carries no positions. `cedar translate-policy` keys each
policy by its `@id` annotation, or `policyN` (N = position among all
statements) when it has none. This scanner finds each top-level statement,
skipping comments and string literals, and computes the same key.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

_ANNOTATION = re.compile(r'@(\w+)\s*(?:\(\s*("(?:[^"\\]|\\.)*")\s*\))?')
_SKIP = re.compile(r"(?:\s+|//[^\n]*)*")


@dataclass(frozen=True)
class Span:
    key: str
    start_line: int
    end_line: int


def _statements(text: str) -> list[tuple[int, int]]:
    """(start offset, end offset) of every `;`-terminated statement."""
    out: list[tuple[int, int]] = []
    start: int | None = None
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "/" and text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == '"':
            if start is None:
                start = i
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif c == ";":
            out.append((start if start is not None else i, i))
            start = None
        elif not c.isspace() and start is None:
            start = i
        i += 1
    return out


def _id_annotation(text: str, pos: int, end: int) -> str | None:
    while True:
        skipped = _SKIP.match(text, pos, end)
        pos = skipped.end() if skipped else pos
        m = _ANNOTATION.match(text, pos, end)
        if m is None:
            return None
        if m.group(1) == "id" and m.group(2):
            try:
                return str(json.loads(m.group(2)))
            except json.JSONDecodeError:
                return m.group(2)[1:-1]
        pos = m.end()


def policy_spans(text: str) -> list[Span]:
    spans: list[Span] = []
    for n, (a, b) in enumerate(_statements(text)):
        key = _id_annotation(text, a, b) or f"policy{n}"
        spans.append(Span(key, text.count("\n", 0, a) + 1, text.count("\n", 0, b) + 1))
    return spans


def first_line_containing(text: str, needle: str) -> int | None:
    k = text.find(needle)
    return None if k < 0 else text.count("\n", 0, k) + 1

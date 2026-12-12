"""The outer structure of a .dw policy set, as far as lint needs it.

Per policy: `@annotations`, effect, scope, and condition clauses
(`when|unless [temporal|guardrails] { … }`). Cedar condition bodies are
not parsed; they are only scanned for embedded `temporal { … }` markers,
which the restricted profile does not allow (their polarity would need a
Cedar parse). Temporal clause bodies are parsed by `temporal.py`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ANNOTATION = re.compile(r'@([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*("(?:\\.|[^"\\])*")\s*\)')


class SourceError(ValueError):
    def __init__(self, message: str, offset: int) -> None:
        super().__init__(message)
        self.offset = offset


@dataclass(frozen=True)
class Clause:
    keyword: str  # when | unless
    tag: str | None  # temporal | guardrails | None (Cedar)
    body: str
    body_offset: int  # file offset of body[0]
    offset: int  # file offset of the keyword
    embedded_temporal: tuple[int, ...] = ()  # file offsets of `temporal {` inside a Cedar body


@dataclass
class Policy:
    id: str
    effect: str
    offset: int
    clauses: list[Clause] = field(default_factory=list[Clause])


@dataclass
class SourceFile:
    text: str
    policies: list[Policy]
    macros: list[int]  # offsets of top-level `def` macro definitions

    def line_col(self, offset: int) -> tuple[int, int]:
        line = self.text.count("\n", 0, offset) + 1
        col = offset - (self.text.rfind("\n", 0, offset) + 1) + 1
        return line, col


class _Scanner:
    def __init__(self, text: str) -> None:
        self.t = text
        self.i = 0

    def ws(self) -> None:
        while self.i < len(self.t):
            if self.t[self.i].isspace():
                self.i += 1
            elif self.t.startswith("//", self.i):
                nl = self.t.find("\n", self.i)
                self.i = len(self.t) if nl < 0 else nl + 1
            else:
                return

    def word(self) -> str | None:
        self.ws()
        m = _IDENT.match(self.t, self.i)
        if not m:
            return None
        self.i = m.end()
        return m.group(0)

    def balanced(self, open_: str, close: str) -> tuple[str, int]:
        """Consume `open_ … close` (strings and comments respected); return (inside, inside offset)."""
        self.ws()
        if not self.t.startswith(open_, self.i):
            raise SourceError(f"expected {open_!r}", self.i)
        start = self.i + 1
        depth, j = 0, self.i
        while j < len(self.t):
            c = self.t[j]
            if c == '"':
                j += 1
                while j < len(self.t) and self.t[j] != '"':
                    j += 2 if self.t[j] == "\\" else 1
            elif self.t.startswith("//", j):
                nl = self.t.find("\n", j)
                j = len(self.t) - 1 if nl < 0 else nl
            elif c == open_:
                depth += 1
            elif c == close:
                depth -= 1
                if depth == 0:
                    self.i = j + 1
                    return self.t[start:j], start
            j += 1
        raise SourceError(f"unbalanced {open_!r}", start - 1)


def _embedded_markers(body: str, base: int) -> tuple[int, ...]:
    """Offsets of `temporal {` markers in a Cedar body, outside strings and comments."""
    out: list[int] = []
    code = re.sub(r'"(?:\\.|[^"\\])*"|//[^\n]*', lambda m: " " * len(m.group(0)), body)
    for m in re.finditer(r"(?<![A-Za-z0-9_.])temporal\s*\{", code):
        out.append(base + m.start())
    return tuple(out)


def parse_source(text: str) -> SourceFile:
    s = _Scanner(text)
    policies: list[Policy] = []
    macros: list[int] = []
    n = 0
    while True:
        s.ws()
        if s.i >= len(text):
            return SourceFile(text, policies, macros)
        start = s.i
        annotations: dict[str, str] = {}
        while True:
            s.ws()
            m = _ANNOTATION.match(text, s.i)
            if not m:
                break
            annotations[m.group(1)] = m.group(2)[1:-1]
            s.i = m.end()
        word = s.word()
        if word == "def":
            macros.append(start)
            # `def cedar|temporal name(params) { body }` (optionally `;`)
            while s.i < len(text) and text[s.i] != "{":
                s.i += 1
            s.balanced("{", "}")
            s.ws()
            if text.startswith(";", s.i):
                s.i += 1
            continue
        if word not in ("permit", "forbid"):
            raise SourceError(f"expected permit, forbid or def, got {word!r}", s.i)
        s.balanced("(", ")")
        pol = Policy(annotations.get("id", f"policy{n}"), word, start)
        n += 1
        while True:
            s.ws()
            if text.startswith(";", s.i):
                s.i += 1
                break
            kw_off = s.i
            kw = s.word()
            if kw not in ("when", "unless"):
                raise SourceError(f"expected when, unless or ';', got {kw!r}", kw_off)
            save = s.i
            tag = s.word()
            if tag not in ("temporal", "guardrails"):
                s.i, tag = save, None
            body, off = s.balanced("{", "}")
            emb = _embedded_markers(body, off) if tag != "temporal" else ()
            pol.clauses.append(Clause(kw, tag, body, off, kw_off, emb))
        policies.append(pol)

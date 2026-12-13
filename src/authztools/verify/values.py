"""Parse the Cedar values SymCC prints in counterexamples into Cedar JSON.

Grammar (cedar-policy-cli 4.15.0 counterexample output):

    value  := INT | STRING | true | false | uid | ext | set | record
    uid    := Name(::Name)* :: STRING
    ext    := Name "(" STRING ")"              e.g. decimal("-0.0001")
    set    := "[" (value ("," value)* ","?)? "]"
    record := "{" (key ":" value ("," key ":" value)* ","?)? "}"
    key    := Name | STRING

Cedar JSON: entity references become {"__entity": {...}} and extension
values {"__extn": {"fn": ..., "arg": ...}}. Anything else is a ValueError.
"""

from __future__ import annotations

import json
import re
from typing import Any

_TOKEN = re.compile(
    r"""\s*(?:
      (?P<str>"(?:[^"\\]|\\.)*")
    | (?P<int>-?\d+)
    | (?P<name>[A-Za-z_][A-Za-z0-9_]*)
    | (?P<sep>::|[\[\]{}(),:])
    )""",
    re.X,
)


class _Parser:
    def __init__(self, text: str) -> None:
        self.toks: list[tuple[str, str]] = []
        pos = 0
        text = text.rstrip()
        while pos < len(text):
            m = _TOKEN.match(text, pos)
            if not m or m.end() == pos:
                raise ValueError(f"unexpected input at {text[pos : pos + 40]!r}")
            kind = m.lastgroup or ""
            self.toks.append((kind, m.group(kind)))
            pos = m.end()
        self.i = 0

    def peek(self) -> tuple[str, str]:
        return self.toks[self.i] if self.i < len(self.toks) else ("eof", "")

    def take(self, value: str | None = None, kind: str | None = None) -> str:
        k, v = self.peek()
        if (value is not None and v != value) or (kind is not None and k != kind) or k == "eof":
            raise ValueError(f"expected {value or kind}, got {v or 'end of input'!r}")
        self.i += 1
        return v

    def done(self) -> None:
        if self.peek()[0] != "eof":
            raise ValueError(f"trailing input {self.peek()[1]!r}")

    def value(self) -> Any:
        k, v = self.peek()
        if k == "str":
            self.i += 1
            return json.loads(v)
        if k == "int":
            self.i += 1
            return int(v)
        if v == "[":
            return self.seq("[", "]", self.value)
        if v == "{":
            return dict(self.seq("{", "}", self.field))
        if k == "name":
            if v in ("true", "false"):
                self.i += 1
                return v == "true"
            return self.named()
        raise ValueError(f"unexpected {v or 'end of input'!r}")

    def named(self) -> Any:
        parts = [self.take(kind="name")]
        if self.peek()[1] == "(":
            self.take("(")
            arg = json.loads(self.take(kind="str"))
            self.take(")")
            return {"__extn": {"fn": parts[0], "arg": arg}}
        while True:
            self.take("::")
            if self.peek()[0] == "str":
                return {"__entity": {"type": "::".join(parts), "id": json.loads(self.take(kind="str"))}}
            parts.append(self.take(kind="name"))

    def field(self) -> tuple[str, Any]:
        k, v = self.peek()
        key = json.loads(self.take(kind="str")) if k == "str" else self.take(kind="name")
        del v
        self.take(":")
        return key, self.value()

    def seq(self, open_: str, close: str, item: Any) -> list[Any]:
        self.take(open_)
        out: list[Any] = []
        while self.peek()[1] != close:
            out.append(item())
            if self.peek()[1] == ",":
                self.take(",")
            elif self.peek()[1] != close:
                raise ValueError(f"expected ',' or {close!r}, got {self.peek()[1]!r}")
        self.take(close)
        return out


def parse_value(text: str) -> Any:
    p = _Parser(text)
    v = p.value()
    p.done()
    return v


def parse_uid(text: str) -> dict[str, str]:
    v = parse_value(text)
    if not isinstance(v, dict) or "__entity" not in v:
        raise ValueError(f"not an entity uid: {text!r}")
    return dict(v["__entity"])  # pyright: ignore[reportUnknownArgumentType]


def uid_text(uid: dict[str, str]) -> str:
    return f"{uid['type']}::{json.dumps(uid['id'])}"

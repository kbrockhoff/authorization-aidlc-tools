"""RFC 8785 JSON Canonicalization Scheme (JCS), for the report digest.

Covers the JSON value space reports use: objects (keys sorted by UTF-16
code units), arrays, strings, booleans, null, integers and finite floats.
Floats are serialised with the shortest round-trip form, in ECMAScript
number notation.
"""

from __future__ import annotations

import decimal
import hashlib
import json
import math
from typing import Any, cast


def _number(x: float) -> str:
    if not math.isfinite(x):
        raise ValueError("JCS has no representation for NaN or infinity")
    if x == 0:
        return "0"
    if x.is_integer() and abs(x) < 2**53:  # exact; larger integers keep only their shortest digits
        return str(int(x))
    r = repr(x)  # shortest round-trip digits
    if "e" not in r:
        return r
    mant, exp = r.split("e")
    e = int(exp)
    if -7 < e < 21:
        # Expand the shortest round-trip digits exactly; format(x, "f") would round to 6 places.
        return format(decimal.Decimal(r), "f")
    return f"{mant}e{'+' if e > 0 else '-'}{abs(e)}"


def canonical(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return _number(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list | tuple):
        return "[" + ",".join(canonical(x) for x in cast("list[Any]", v)) + "]"
    if isinstance(v, dict):
        d = cast("dict[str, Any]", v)
        keys = sorted(d, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(f"{json.dumps(k, ensure_ascii=False)}:{canonical(d[k])}" for k in keys) + "}"
    raise TypeError(f"not a JSON value: {type(v).__name__}")


def digest(v: Any) -> str:
    """SHA-256 of the canonical form (the digest the design signs)."""
    return hashlib.sha256(canonical(v).encode()).hexdigest()

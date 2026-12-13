"""Counterexample evidence in a report bundle, and replay (`authztools explain`).

Bundle layout (docs/design/audit-report.md §3):

    <bundle>/evidence/inputs/<file>                   copies of the evaluated files
    <bundle>/evidence/counterexamples/<id>.json       {"counterexample": <record>, "replay": {...}}

The record is the report's counterexample object. `replay` names the query
and the bundle-relative schema and policy files, so the bundle alone is
enough to re-evaluate it.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from authztools.toolchain import AuthorizeResult, Toolchain
from authztools.verify.counterexample import CounterexampleError, Replay, Slice, evaluate, violated

INPUTS = Path("evidence") / "inputs"
COUNTEREXAMPLES = Path("evidence") / "counterexamples"


def _copy_input(bundle: Path, src: Path) -> str:
    """Copy into evidence/inputs, named <sha256-prefix>-<basename> so different files never collide."""
    digest = hashlib.sha256(src.read_bytes()).hexdigest()[:12]
    rel = INPUTS / f"{digest}-{src.name}"
    dest = bundle / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists():
        shutil.copyfile(src, dest)
    return rel.as_posix()


def write(bundle: Path, rec: dict[str, Any], replay: Replay) -> Path:
    doc = {
        "counterexample": rec,
        "replay": {
            "query": replay.query,
            "env": list(replay.env),
            "schema": _copy_input(bundle, replay.schema),
            "policies": [_copy_input(bundle, p) for p in replay.policies],
        },
    }
    path = bundle / COUNTEREXAMPLES / f"{rec['id']}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=1) + "\n")
    return path


@dataclass(frozen=True)
class Explanation:
    record: dict[str, Any]
    replay: Replay
    results: list[AuthorizeResult]
    reproduced: bool  # still violates the property with the recorded decision


def explain(tc: Toolchain, bundle: Path, cx_id: str) -> Explanation:
    path = bundle / COUNTEREXAMPLES / f"{cx_id}.json"
    if not path.is_file():
        raise CounterexampleError(f"no counterexample {cx_id!r} in {bundle}")
    doc = cast("dict[str, Any]", json.loads(path.read_text()))
    rec, rp = cast("dict[str, Any]", doc["counterexample"]), cast("dict[str, Any]", doc["replay"])
    for rel in [rp["schema"], *rp["policies"]]:
        p = (bundle / rel).resolve()
        if not p.is_relative_to(bundle.resolve()) or not p.is_file():
            raise CounterexampleError(f"replay input {rel!r} is missing from the bundle")
    replay = Replay(
        query=str(rp["query"]),
        env=cast("tuple[str, str, str]", tuple(rp["env"])),
        schema=bundle / rp["schema"],
        policies=tuple(bundle / p for p in rp["policies"]),
    )
    req = cast("dict[str, Any]", rec["request"])
    s = Slice(
        req["principal"], req["action"], req["resource"], req.get("context", {}), rec.get("entities", [])
    )
    results = evaluate(tc, replay, s)
    reproduced = violated(replay.query, results) and results[0].decision.value == rec.get("actual")
    return Explanation(rec, replay, results, reproduced)

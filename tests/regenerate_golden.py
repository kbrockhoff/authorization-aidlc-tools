"""Re-record tests/golden/*.json from the real pinned tools.

    uv run python tests/regenerate_golden.py [CASE ...]

Only after a deliberate pin upgrade or a new case. Review the diff: a
changed `result` means the adapter now reads the tools differently.
Raw `stdout` of symcc counterexamples and TPE residuals changes on every
run (the tools print them in hash order); the parsed `result` is sorted
and stable, so only diffs in `result` or `argv` matter.
"""

from __future__ import annotations

import json
import os
import sys

from authztools.toolchain import CORE, Toolchain, subprocess_runner
from authztools.toolchain._json import as_object
from golden_cases import CASES, GOLDEN_DIR, REPO, RecordingRunner, golden_path, run_case


def main(names: list[str]) -> int:
    os.chdir(REPO)
    tc0 = Toolchain.discover([*CORE, "cosign"])
    paths = {t.name: t.path for t in tc0.info()}
    GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
    for name in names or list(CASES):
        rec = RecordingRunner(subprocess_runner, paths)
        result = run_case(CASES[name], Toolchain({t.name: t for t in tc0.info()}, runner=rec))
        doc = {"case": name, "calls": rec.calls, "result": result}
        golden_path(name).write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
        print(f"{name}: {_summary(result)}")
    return 0


def _summary(result: object) -> str:
    d = as_object(result) or {}
    return next((f"{k}={d[k]}" for k in ("status", "decision", "valid", "ok", "raises") if k in d), "ok")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

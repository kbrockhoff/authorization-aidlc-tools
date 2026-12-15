"""Reusable workflows are versioned with the CLI (authztools-1bp.20).

Each shared workflow `.github/workflows/authz-*.yml` installs the CLI and
toolchain of its own release through the `authztools-version` input. Its
default must equal the package version, and carry release-please's
`x-release-please-version` annotation. The file must also be listed in
`release-please-config.json` `extra-files`, so a release PR bumps it along
with `pyproject.toml`. A workflow added without the annotation or the
registration, or with a stale version, fails here.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

from golden_cases import REPO

ANNOTATION = "x-release-please-version"
INPUT = "authztools-version"


def problems(root: Path) -> list[str]:
    version = str(tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"])
    cfg = json.loads((root / "release-please-config.json").read_text())
    extra = cast("list[Any]", cfg["packages"]["."].get("extra-files", []))
    registered: dict[str, str] = {}
    out: list[str] = []
    for e in extra:
        path, kind = (
            (e, "generic") if isinstance(e, str) else (str(e.get("path")), str(e.get("type", "generic")))
        )
        registered[path] = kind
        if not (root / path).is_file():
            out.append(f"release-please-config.json: extra file {path} does not exist")
    gh = root / ".github"
    for f in sorted(gh.rglob("*.y*ml")):
        rel = f.relative_to(root).as_posix()
        text = f.read_text()
        annotated = [ln for ln in text.splitlines() if ANNOTATION in ln]
        is_shared = f.parent.name == "workflows" and f.name.startswith("authz-")
        if is_shared:
            doc = cast("dict[Any, Any]", yaml.safe_load(text) or {})
            on = cast("dict[str, Any]", doc.get("on", doc.get(True)) or {})  # YAML 1.1 reads `on` as True
            call = cast("dict[str, Any]", on.get("workflow_call") or {})
            inputs = cast("dict[str, Any]", call.get("inputs") or {})
            if INPUT not in inputs:
                out.append(f"{rel}: workflow_call input `{INPUT}` is missing")
            elif str(inputs[INPUT].get("default")) != version:
                out.append(
                    f"{rel}: `{INPUT}` default {inputs[INPUT].get('default')!r} != package version {version}"
                )
            if not any(re.search(rf"#\s*{ANNOTATION}", ln) for ln in _input_default_lines(text, INPUT)):
                out.append(f"{rel}: the `{INPUT}` default needs `# {ANNOTATION}`")
        if (annotated or is_shared) and registered.get(rel) != "generic":
            out.append(f"{rel}: not registered as a generic extra file in release-please-config.json")
        for ln in annotated:
            if version not in ln:
                out.append(f"{rel}: annotated line does not carry {version}: {ln.strip()}")
    return out


def _input_default_lines(text: str, name: str) -> list[str]:
    """The `default:` line(s) inside the block of input `name` (by indentation)."""
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        m = re.match(rf"^(\s*){re.escape(name)}:\s*$", ln)
        if not m:
            continue
        indent, out = len(m.group(1)), list[str]()
        for nxt in lines[i + 1 :]:
            if nxt.strip() and len(nxt) - len(nxt.lstrip()) <= indent:
                break
            if re.match(r"^\s*default:", nxt):
                out.append(nxt)
        return out
    return []


def test_repository_workflows_are_versioned_with_the_cli() -> None:
    assert problems(REPO) == []


def test_uv_lock_is_bumped_with_the_package() -> None:
    """The release PR must bump the project's own entry in uv.lock, or `uv sync --locked` fails on it."""
    project = tomllib.loads((REPO / "pyproject.toml").read_text())["project"]
    lock = tomllib.loads((REPO / "uv.lock").read_text())
    entries = [p for p in lock["package"] if p["name"] == project["name"]]
    assert [p["version"] for p in entries] == [project["version"]]
    cfg = json.loads((REPO / "release-please-config.json").read_text())
    pkg = cfg["packages"]["."]
    assert pkg["package-name"] == project["name"]
    expected = {
        "type": "toml",
        "path": "uv.lock",
        "jsonpath": f"$.package[?(@.name.value=='{project['name']}')].version",
    }
    assert expected in pkg["extra-files"]


def _repo(tmp_path: Path, workflow: str | None, extra: list[Any]) -> Path:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "authztools"\nversion = "1.4.0"\n')
    cfg = {"packages": {".": {"package-name": "authztools", "extra-files": extra}}}
    (tmp_path / "release-please-config.json").write_text(json.dumps(cfg))
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    if workflow is not None:
        (wf / "authz-check.yml").write_text(workflow)
    return tmp_path


GOOD = """\
on:
  workflow_call:
    inputs:
      authztools-version:
        type: string
        default: "1.4.0" # x-release-please-version
jobs: {}
"""
REG = [{"type": "generic", "path": ".github/workflows/authz-check.yml"}]
TWO_INPUTS = """\
on:
  workflow_call:
    inputs:
      other:
        type: string
        default: "1.4.0" # x-release-please-version
      authztools-version:
        type: string
        default: "1.4.0"
jobs: {}
"""


@pytest.mark.parametrize(
    ("workflow", "extra", "why"),
    [
        (GOOD, REG, None),
        (GOOD, [], "not registered"),
        (GOOD.replace(" # x-release-please-version", ""), REG, "needs `# x-release-please-version`"),
        (GOOD.replace("1.4.0", "1.3.9"), REG, "!= package version 1.4.0"),
        (GOOD.replace("authztools-version", "version"), REG, "input `authztools-version` is missing"),
        (None, REG, "does not exist"),
        (TWO_INPUTS, REG, "needs `# x-release-please-version`"),  # annotation on another input only
    ],
)
def test_checker(tmp_path: Path, workflow: str | None, extra: list[Any], why: str | None) -> None:
    found = problems(_repo(tmp_path, workflow, extra))
    if why is None:
        assert found == []
    else:
        assert any(why in p for p in found), found

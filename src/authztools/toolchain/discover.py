"""Find the pinned binaries and check them against the pins."""

from __future__ import annotations

import hashlib
import os
import shutil
from collections.abc import Iterable
from pathlib import Path

from authztools.toolchain.errors import ToolNotFoundError, ToolVersionError
from authztools.toolchain.pins import PINS, Pin
from authztools.toolchain.results import ToolInfo
from authztools.toolchain.runner import Runner

TOOLCHAIN_DIR_ENV = "AUTHZTOOLS_TOOLCHAIN_DIR"
_SRC_CHECKOUT_ROOT = Path(__file__).resolve().parents[3]


def candidate_paths(name: str, search_from: Path | None = None) -> list[Path]:
    """Where to look for `name`, in order:

    1. `$CEDAR` / `$CVC5` / `$DOGWOOD` / `$KETO` (an explicit file path);
    2. `$AUTHZTOOLS_TOOLCHAIN_DIR/bin/<name>`;
    3. `.tools/bin/<name>` in `search_from` (default: cwd) or any ancestor;
    4. `.tools/bin/<name>` in the source checkout this package runs from;
    5. `<name>` on PATH.
    """
    env_path = os.environ.get(name.upper())
    if env_path:
        return [Path(env_path)]
    out: list[Path] = []
    tdir = os.environ.get(TOOLCHAIN_DIR_ENV)
    if tdir:
        out.append(Path(tdir) / "bin" / name)
    start = (search_from or Path.cwd()).resolve()
    out.extend(d / ".tools" / "bin" / name for d in (start, *start.parents))
    out.append(_SRC_CHECKOUT_ROOT / ".tools" / "bin" / name)
    which = shutil.which(name)
    if which:
        out.append(Path(which))
    return out


def locate(name: str, search_from: Path | None = None) -> Path:
    for p in candidate_paths(name, search_from):
        if p.is_file() and os.access(p, os.X_OK):
            return p.resolve()
    hint = "run tools/install-toolchain, or set " + name.upper() + " / " + TOOLCHAIN_DIR_ENV
    raise ToolNotFoundError(f"{name} not found ({hint})")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_tool(pin: Pin, path: Path, runner: Runner, timeout: float = 30.0) -> ToolInfo:
    """Refuse a binary whose version or build features differ from the pin."""
    r = runner([str(path), *pin.version_args], timeout=timeout)
    lines = [ln.strip() for ln in r.stdout.strip().splitlines()] or [""]
    first = lines[0]
    if pin.any_line:
        hits = [m for ln in lines if (m := pin.version_re.match(ln))]
        m = hits[0] if len(hits) == 1 else None
        first = next((ln for ln in lines if pin.version_re.match(ln)), first)
    else:
        m = pin.version_re.match(first)
    if r.returncode != 0 or not m:
        raise ToolVersionError(
            f"{pin.name} at {path}: unrecognised `{' '.join(pin.version_args)}` output {first!r}"
        )
    found = m.group(1)
    if found != pin.version:
        raise ToolVersionError(
            f"{pin.name} at {path} is version {found}, pinned {pin.version} (run tools/install-toolchain)"
        )
    features: list[str] = []
    for feature, probe in pin.feature_probes:
        pr = runner([str(path), *probe], timeout=timeout)
        if pr.returncode != 0:
            raise ToolVersionError(
                f"{pin.name} at {path} lacks build feature {feature!r} "
                f"(`{pin.name} {' '.join(probe)}` failed); run tools/install-toolchain"
            )
        features.append(feature)
    return ToolInfo(
        name=pin.name, version=found, path=str(path), sha256=sha256_file(path), features=tuple(features)
    )


def discover(names: Iterable[str], runner: Runner, search_from: Path | None = None) -> dict[str, ToolInfo]:
    return {n: check_tool(PINS[n], locate(n, search_from), runner) for n in names}

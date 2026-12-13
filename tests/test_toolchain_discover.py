"""Version pinning: the adapter refuses to run on a mismatch."""

from __future__ import annotations

import stat
from collections.abc import Sequence
from pathlib import Path

import pytest

from authztools.cli import EXIT_TOOLCHAIN, main
from authztools.toolchain import Completed, Runner, Toolchain, ToolNotFoundError, ToolVersionError
from authztools.toolchain.discover import check_tool, locate
from authztools.toolchain.pins import CEDAR, CVC5, DOGWOOD, Pin


def fake_runner(outputs: dict[tuple[str, ...], tuple[int, str]]) -> Runner:
    def run(argv: Sequence[str], *, timeout: float | None) -> Completed:
        del timeout
        rc, out = outputs.get(tuple(argv[1:]), (2, ""))
        return Completed(argv=tuple(argv), returncode=rc, stdout=out, stderr="")

    return run


@pytest.fixture
def binary(tmp_path: Path) -> Path:
    p = tmp_path / "tool"
    p.write_bytes(b"not really a tool")
    return p


def test_matching_cedar_with_features_is_accepted(binary: Path) -> None:
    run = fake_runner(
        {
            ("--version",): (0, "cedar-policy-cli 4.15.0\n"),
            ("symcc", "--help"): (0, "help"),
            ("tpe", "--help"): (0, "help"),
        }
    )
    info = check_tool(CEDAR, binary, run)
    assert (info.version, info.features) == ("4.15.0", ("analyze", "experimental"))
    assert len(info.sha256) == 64


@pytest.mark.parametrize(
    ("pin", "version_line"),
    [
        (CEDAR, "cedar-policy-cli 4.14.0"),
        (CEDAR, "cedar-policy-cli 4.15.1"),
        (CVC5, "This is cvc5 version 1.3.0 [git abc on branch HEAD]"),
        (DOGWOOD, "dogwood 1.2.0"),
    ],
)
def test_version_mismatch_is_refused(pin: Pin, version_line: str, binary: Path) -> None:
    run = fake_runner({("--version",): (0, version_line + "\n")})
    with pytest.raises(ToolVersionError, match="pinned"):
        check_tool(pin, binary, run)


def test_unrecognised_version_output_is_refused(binary: Path) -> None:
    with pytest.raises(ToolVersionError, match="unrecognised"):
        check_tool(CEDAR, binary, fake_runner({("--version",): (0, "cedar 4.15.0\n")}))


def test_cedar_without_analyze_feature_is_refused(binary: Path) -> None:
    run = fake_runner({("--version",): (0, "cedar-policy-cli 4.15.0\n"), ("tpe", "--help"): (0, "")})
    with pytest.raises(ToolVersionError, match="analyze"):
        check_tool(CEDAR, binary, run)


def _script(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_real_subprocess_version_mismatch_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """End to end through the real runner: a wrong-version binary on $CEDAR stops discovery."""
    monkeypatch.setenv("CEDAR", str(_script(tmp_path / "cedar", 'echo "cedar-policy-cli 4.14.0"\n')))
    with pytest.raises(ToolVersionError, match=r"4\.14\.0, pinned 4\.15\.0"):
        Toolchain.discover(["cedar"])


def test_cli_exits_nonzero_on_version_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CEDAR", str(_script(tmp_path / "cedar", 'echo "cedar-policy-cli 4.14.0"\n')))
    assert main(["toolchain"]) == EXIT_TOOLCHAIN
    assert "pinned 4.15.0" in capsys.readouterr().err


def test_missing_tool_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DOGWOOD", str(tmp_path / "absent"))
    with pytest.raises(ToolNotFoundError, match="install-toolchain"):
        locate("dogwood")

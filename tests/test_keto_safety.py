"""Keto deployment safety and apply (authztools-75t)."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from authztools.cli import EXIT_REFUSED, EXIT_UNSOUND, main
from authztools.toolchain import KetoClient, Toolchain
from authztools.translate.keto import KetoTranslation, translate
from authztools.translate.keto.apply import execute, plan
from authztools.translate.keto.live import drift
from authztools.translate.keto.render import keto_yml
from authztools.translate.keto.safety import check_config, preflight
from golden_cases import REPO

F = REPO / "tests" / "fixtures" / "rebac"
SCHEMA, POLICIES, ENTITIES = F / "schema.cedarschema", F / "policies.cedar", F / "entities.json"
SRC = ["--schema", str(SCHEMA), "--policies", str(POLICIES), "--entities", str(ENTITIES)]
SAFE = keto_yml(22)


def _codes(cfg: str, need: int = 19) -> list[str]:
    return [f.code for f in check_config(cfg, need)]


# --------------------------------------------------------------------------- config (offline)


def test_generated_config_is_safe() -> None:
    assert _codes(SAFE) == []


def test_strict_mode_off_is_flagged() -> None:
    assert _codes(SAFE.replace("experimental_strict_mode: true", "experimental_strict_mode: false")) == [
        "KETO-STRICT-OFF"
    ]
    assert _codes(SAFE.replace("  experimental_strict_mode: true\n", "")) == ["KETO-STRICT-OFF"]


def test_default_or_low_depth_is_flagged() -> None:
    assert _codes(SAFE.replace("  max_read_depth: 22\n", "")) == ["KETO-DEPTH"]  # Keto default 5
    assert _codes(SAFE, need=23) == ["KETO-DEPTH"]


@pytest.mark.parametrize(
    ("host_line", "exposed"),
    [
        ("    host: 127.0.0.1\n", False),
        ("    host: localhost\n", False),
        ('    host: "::1"\n', False),
        ("    host: unix:/run/keto-write.sock\n", False),
        ("    host: 0.0.0.0\n", True),
        ("    host: 10.0.0.5\n", True),
        ("", True),  # Keto's default binds all interfaces
    ],
)
def test_write_api_binding(host_line: str, exposed: bool) -> None:
    cfg = SAFE.replace("    host: 127.0.0.1\n", host_line)
    assert ("KETO-WRITE-EXPOSED" in _codes(cfg)) is exposed


def test_invalid_config() -> None:
    assert _codes("namespaces: [") == ["KETO-CONFIG-INVALID"]


# --------------------------------------------------------------------------- live


@pytest.fixture(scope="module")
def ref(keto_toolchain: Toolchain) -> KetoTranslation:
    return translate(keto_toolchain, SCHEMA, POLICIES, ENTITIES, prove=False)


def _namespaces(t: KetoTranslation) -> list[str]:
    return ["User", "Group", *t.encoding.namespaces]


@pytest.fixture
def empty_keto(keto_toolchain: Toolchain, ref: KetoTranslation) -> Iterator[KetoClient]:
    f = ref.files()
    with keto_toolchain.keto_server(f["keto.yml"], f["namespaces.keto.ts"], _namespaces(ref)) as k:
        yield k


def _tuple(ns: str, obj: str, rel: str, sub: str) -> dict[str, Any]:
    return {"namespace": ns, "object": obj, "relation": rel, "subject_id": sub}


@pytest.mark.toolchain
def test_apply_to_empty_keto(empty_keto: KetoClient, ref: KetoTranslation) -> None:
    p = plan(empty_keto, ref)
    assert [k for k, _ in p.steps] == ["missing-exclusion", "missing-grant"]  # exclusions first
    assert p.changes == len(ref.tuples)
    execute(empty_keto, p)
    assert drift(empty_keto, ref).items == []


@pytest.mark.toolchain
def test_apply_repairs_drift_in_safe_order(empty_keto: KetoClient, ref: KetoTranslation) -> None:
    execute(empty_keto, plan(empty_keto, ref))
    empty_keto.delete([_tuple("Document", "notes", "banned", "mallory")])
    empty_keto.write(
        [_tuple("Document", "budget", "viewer", "zoe"), _tuple("Document", "spec", "banned", "zoe")]
    )
    p = plan(empty_keto, ref)
    assert [(k, len(ts)) for k, ts in p.steps] == [
        ("missing-exclusion", 1),  # restore the ban before anything else
        ("excess-grant", 1),
        ("excess-exclusion", 1),  # relax restrictions last
    ]
    execute(empty_keto, p)
    assert drift(empty_keto, ref).items == []


@pytest.mark.toolchain
def test_preflight_flags_unloaded_namespaces(keto_toolchain: Toolchain, ref: KetoTranslation) -> None:
    """A Keto whose OPL failed to parse still reports ready."""
    f = ref.files()
    with keto_toolchain.keto_server(f["keto.yml"], "class Broken {", []) as k:
        assert [x.code for x in preflight(k, _namespaces(ref))] == ["KETO-NAMESPACES-MISSING"]


@pytest.mark.toolchain
def test_preflight_flags_write_api_at_client_url(empty_keto: KetoClient, ref: KetoTranslation) -> None:
    assert preflight(empty_keto, _namespaces(ref), [empty_keto.read_url]) == []
    assert empty_keto.write_url is not None
    codes = [x.code for x in preflight(empty_keto, _namespaces(ref), [empty_keto.write_url])]
    assert codes == ["KETO-WRITE-EXPOSED"]


# --------------------------------------------------------------------------- CLI


def _config(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "keto.yml"
    p.write_text(text)
    return p


@pytest.mark.toolchain
def test_cli_check_config(
    keto_toolchain: Toolchain, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    del keto_toolchain
    assert main(["keto", "check-config", *SRC, "--config", str(_config(tmp_path, SAFE))]) == 0
    exposed = _config(tmp_path, SAFE.replace("    host: 127.0.0.1\n", "    host: 0.0.0.0\n"))
    assert main(["keto", "check-config", *SRC, "--config", str(exposed)]) == EXIT_UNSOUND
    assert (
        main(["keto", "check-config", *SRC, "--config", str(exposed), "--accept", "KETO-WRITE-EXPOSED"]) == 0
    )
    strict_off = _config(
        tmp_path, SAFE.replace("experimental_strict_mode: true", "experimental_strict_mode: false")
    )
    assert main(
        ["keto", "check-config", *SRC, "--config", str(strict_off), "--accept", "KETO-STRICT-OFF"]
    ) == (EXIT_REFUSED)
    assert "cannot accept" in capsys.readouterr().err


@pytest.mark.toolchain
def test_cli_apply(empty_keto: KetoClient, ref: KetoTranslation, tmp_path: Path) -> None:
    assert empty_keto.write_url is not None
    urls = ["--read-url", empty_keto.read_url, "--write-url", empty_keto.write_url]
    cfg = ["--config", str(_config(tmp_path, SAFE))]
    assert main(["keto", "apply", *SRC, *cfg, *urls, "--dry-run"]) == 0
    assert len(drift(empty_keto, ref).items) == len(ref.tuples)  # dry run wrote nothing
    assert main(["keto", "apply", *SRC, *cfg, *urls]) == 0
    assert drift(empty_keto, ref).items == []


@pytest.mark.toolchain
def test_cli_apply_refuses_unsafe_deployment(
    empty_keto: KetoClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert empty_keto.write_url is not None
    urls = ["--read-url", empty_keto.read_url, "--write-url", empty_keto.write_url]
    strict_off = _config(
        tmp_path, SAFE.replace("experimental_strict_mode: true", "experimental_strict_mode: false")
    )
    assert main(["keto", "apply", *SRC, "--config", str(strict_off), *urls]) == EXIT_REFUSED
    exposed = ["--exposed-url", empty_keto.write_url]
    assert (
        main(["keto", "apply", *SRC, "--config", str(_config(tmp_path, SAFE)), *urls, *exposed])
        == EXIT_REFUSED
    )
    assert "nothing written" in capsys.readouterr().err
    assert empty_keto.list_tuples("Document") == []

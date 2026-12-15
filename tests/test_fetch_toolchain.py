"""tools/fetch-toolchain: prebuilt, signed toolchain archives (authztools-1bp.18).

A local `file://` release, signed with a test key (offline: nothing goes to
Rekor), stands in for the GitHub release. Anything that does not verify
exits 1 and installs nothing; only a missing archive exits 3 (build instead).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from authztools.toolchain import Toolchain
from golden_cases import REPO

SCRIPT = REPO / "tools" / "fetch-toolchain"
VERSION = "9.9.9"
SUMS = "TOOLCHAIN-SHA256SUMS"


def platform() -> str:
    return subprocess.run(
        [str(SCRIPT), "--print-platform"], capture_output=True, text=True, check=True
    ).stdout.strip()


def archive(entries: dict[str, bytes], symlink: str | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        d = tarfile.TarInfo("bin")
        d.type = tarfile.DIRTYPE
        d.mode = 0o755
        tar.addfile(d)
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))
        if symlink:
            info = tarfile.TarInfo(symlink)
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tar.addfile(info)
    return buf.getvalue()


class Release:
    def __init__(self, tc: Toolchain, root: Path) -> None:
        self.tc, self.dir, self.root = tc, root / "release", root
        self.dir.mkdir()
        self.prefix = root / "prefix"
        (self.prefix / "bin").mkdir(parents=True)
        cosign = next(Path(t.path) for t in tc.info() if t.name == "cosign")  # wherever discovery found it
        shutil.copy2(cosign, self.prefix / "bin" / "cosign")  # pinned already: no download
        self.key, self.pub = tc.cosign.generate_key_pair(root / "release-key")
        self.config = root / "signing-config.json"
        self.config.write_text(json.dumps(tc.cosign.signing_config_offline()))

    def publish(self, data: bytes, *, sign: bool = True, key: Path | None = None) -> None:
        asset = f"authztools-toolchain-{platform()}.tar.gz"
        (self.dir / asset).write_bytes(data)
        (self.dir / "TOOLCHAIN-SHA256SUMS").write_text(f"{hashlib.sha256(data).hexdigest()}  {asset}\n")
        if sign:
            subprocess.run(
                [str(self.prefix / "bin" / "cosign"), "sign-blob", "--yes", "--key", str(key or self.key),
                 "--signing-config", str(self.config), "--bundle", str(self.dir / f"{SUMS}.sigstore.json"),
                 str(self.dir / SUMS)],
                check=True, capture_output=True, env={**os.environ, "COSIGN_PASSWORD": ""},
            )  # fmt: skip

    def fetch(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(SCRIPT), "--version", VERSION, "--prefix", str(self.prefix),
             "--base-url", self.dir.as_uri(), "--key", str(self.pub)],
            capture_output=True, text=True, check=False,
        )  # fmt: skip

    def installed(self) -> set[str]:
        return {p.name for p in (self.prefix / "bin").iterdir()} - {"cosign"}


@pytest.fixture
def rel(cosign_toolchain: Toolchain, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Release:
    monkeypatch.setenv("COSIGN_PASSWORD", "")
    return Release(cosign_toolchain, tmp_path)


GOOD = {"bin/cedar": b"#!/bin/sh\necho cedar\n", "bin/cvc5": b"#!/bin/sh\necho cvc5\n"}


@pytest.mark.toolchain
def test_installs_a_verified_archive(rel: Release) -> None:
    rel.publish(archive(GOOD))
    r = rel.fetch()
    assert r.returncode == 0, r.stderr
    assert rel.installed() == {"cedar", "cvc5"}
    assert os.access(rel.prefix / "bin" / "cedar", os.X_OK)


@pytest.mark.toolchain
def test_tampering_is_refused_not_rebuilt(rel: Release) -> None:
    rel.publish(archive(GOOD))
    asset = next(rel.dir.glob("*.tar.gz"))
    asset.write_bytes(archive({**GOOD, "bin/cedar": b"#!/bin/sh\necho evil\n"}))  # after signing
    r = rel.fetch()
    assert (r.returncode, rel.installed()) == (1, set()), r.stderr
    assert "does not match the signed TOOLCHAIN-SHA256SUMS" in r.stderr


@pytest.mark.toolchain
def test_edited_sums_or_another_key_fail_the_signature(rel: Release) -> None:
    data = archive(GOOD)
    rel.publish(data)
    sums = rel.dir / "TOOLCHAIN-SHA256SUMS"
    sums.write_text(sums.read_text().replace(hashlib.sha256(data).hexdigest()[:8], "00000000"))
    r = rel.fetch()
    assert (r.returncode, rel.installed()) == (1, set()) and "does not verify" in r.stderr
    other, _ = rel.tc.cosign.generate_key_pair(rel.root / "other")
    rel.publish(data, key=other)
    r = rel.fetch()
    assert (r.returncode, rel.installed()) == (1, set()) and "does not verify" in r.stderr


@pytest.mark.toolchain
def test_unsigned_release_is_refused(rel: Release) -> None:
    rel.publish(archive(GOOD), sign=False)
    r = rel.fetch()
    assert (r.returncode, rel.installed()) == (1, set()) and "not signed" in r.stderr


@pytest.mark.toolchain
@pytest.mark.parametrize(
    ("entries", "symlink", "why"),
    [
        ({**GOOD, "bin/../../evil": b"x"}, None, "outside bin/"),
        ({**GOOD, "etc/evil": b"x"}, None, "outside bin/"),
        (GOOD, "bin/link", "other than files"),
    ],
)
def test_signed_archive_with_unsafe_entries_is_refused(
    rel: Release, entries: dict[str, bytes], symlink: str | None, why: str
) -> None:
    rel.publish(archive(entries, symlink))  # correctly signed: the file list is still checked
    r = rel.fetch()
    assert (r.returncode, rel.installed()) == (1, set()) and why in r.stderr, r.stderr


@pytest.mark.toolchain
def test_missing_release_or_platform_asks_for_a_build(rel: Release) -> None:
    r = rel.fetch()
    assert r.returncode == 3 and "no prebuilt toolchain" in r.stderr
    rel.publish(archive(GOOD))
    next(rel.dir.glob("*.tar.gz")).unlink()
    r = rel.fetch()
    assert r.returncode == 3 and f"no authztools-toolchain-{platform()}" in r.stderr

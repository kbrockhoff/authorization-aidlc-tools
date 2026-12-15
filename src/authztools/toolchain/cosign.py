"""Typed wrapper over the pinned `cosign` binary (authztools-hxb): signs an
in-toto Statement into a Sigstore bundle (DSSE envelope) and verifies it.

- Bundles and signing configs are written to stdout (`/dev/stdout`), so the
  adapter never reads files the tool wrote and golden replay works.
- Key-based signing (a key file or KMS URI) uses an offline signing config
  with no Fulcio, Rekor or TSA: nothing is uploaded anywhere. Its bundles
  carry no transparency-log entry, so verification needs `ignore_tlog`.
- Keyless signing (no key) uses cosign's default Sigstore services with the
  ambient OIDC identity (CI), and is logged in Rekor.
- Encrypted keys read their password from COSIGN_PASSWORD; stdin is closed,
  so a missing password fails instead of prompting.

Unrecognised output raises ToolOutputError; it is never a pass.
"""

from __future__ import annotations

import base64
import binascii
import json
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from authztools.toolchain._json import as_object
from authztools.toolchain.errors import ToolOutputError
from authztools.toolchain.runner import Completed, Runner

BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
SIGNING_CONFIG_MEDIA_TYPE = "application/vnd.dev.sigstore.signingconfig.v0.2+json"
IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
_VERIFIED = "Verified OK"
_FAILED = "error during command execution"


@dataclass(frozen=True)
class VerifyResult:
    verified: bool
    message: str  # cosign's reason when not verified


def _json_stdout(c: Completed, what: str) -> dict[str, Any]:
    if c.timed_out:
        raise ToolOutputError(f"cosign {what} timed out")
    if c.returncode != 0:
        raise ToolOutputError(f"cosign {what} exited {c.returncode}: {c.stderr.strip()[:400]}")
    try:
        d: Any = json.loads(c.stdout)
    except json.JSONDecodeError as e:
        raise ToolOutputError(f"cosign {what} printed invalid JSON: {e}") from e
    obj = as_object(d)
    if obj is None:
        raise ToolOutputError(f"cosign {what} printed JSON that is not an object")
    return obj


def parse_signing_config(c: Completed) -> dict[str, Any]:
    """An offline signing config: no Fulcio, OIDC, Rekor or TSA service."""
    d = _json_stdout(c, "signing-config create")
    if d.get("mediaType") != SIGNING_CONFIG_MEDIA_TYPE:
        raise ToolOutputError(f"unexpected signing config mediaType {d.get('mediaType')!r}")
    services = {k: v for k, v in d.items() if k.endswith("Urls") and v}
    if services:
        raise ToolOutputError(f"signing config is not offline: {sorted(services)}")
    return d


def decode_statement(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """The in-toto Statement inside a bundle's DSSE envelope (signature not checked)."""
    env = as_object(bundle.get("dsseEnvelope")) or {}
    if env.get("payloadType") != IN_TOTO_PAYLOAD_TYPE:
        raise ToolOutputError(f"bundle payloadType is {env.get('payloadType')!r}, not in-toto")
    try:
        st: Any = json.loads(base64.b64decode(str(env.get("payload")), validate=True))
    except (binascii.Error, json.JSONDecodeError, UnicodeDecodeError) as e:
        raise ToolOutputError(f"bundle payload is not a JSON statement: {e}") from e
    obj = as_object(st)
    if obj is None or obj.get("_type") != STATEMENT_TYPE:
        raise ToolOutputError("bundle payload is not an in-toto Statement v1")
    return obj


def parse_attest(c: Completed, statement: Mapping[str, Any]) -> dict[str, Any]:
    """The bundle; its DSSE payload must be exactly the statement we asked to sign."""
    if "Wrote bundle to file /dev/stdout" not in c.stderr:
        raise ToolOutputError(f"cosign attest-blob did not report the bundle: {c.stderr.strip()[:400]}")
    b = _json_stdout(c, "attest-blob")
    if b.get("mediaType") != BUNDLE_MEDIA_TYPE:
        raise ToolOutputError(f"unexpected bundle mediaType {b.get('mediaType')!r}")
    if not (as_object(b.get("dsseEnvelope")) or {}).get("signatures"):
        raise ToolOutputError("bundle has no DSSE signature")
    if decode_statement(b) != dict(statement):
        raise ToolOutputError("the signed payload differs from the statement given to cosign")
    return b


def parse_verify(c: Completed) -> VerifyResult:
    if c.timed_out:
        raise ToolOutputError("cosign verify-blob-attestation timed out")
    text = f"{c.stdout}\n{c.stderr}"
    if c.returncode == 0:
        if _VERIFIED not in text:
            raise ToolOutputError("cosign verify-blob-attestation exited 0 without 'Verified OK'")
        return VerifyResult(True, "")
    if c.returncode == 1 and _FAILED in text:
        reason = next((ln.strip() for ln in reversed(text.splitlines()) if _FAILED in ln), text.strip())
        return VerifyResult(False, reason.split(f"{_FAILED}: ", 1)[-1])
    raise ToolOutputError(f"cosign verify-blob-attestation exited {c.returncode}: {text.strip()[:400]}")


def parse_generate_key_pair(c: Completed) -> tuple[Path, Path]:
    if c.timed_out or c.returncode != 0:
        raise ToolOutputError(f"cosign generate-key-pair failed: {c.stderr.strip()[:400]}")
    found: dict[str, Path] = {}
    for line in f"{c.stdout}\n{c.stderr}".splitlines():
        for kind in ("Private", "Public"):
            prefix = f"{kind} key written to "
            if line.startswith(prefix):
                found[kind] = Path(line.removeprefix(prefix).strip())
    if set(found) != {"Private", "Public"}:
        raise ToolOutputError("cosign generate-key-pair did not report both key files")
    return found["Private"], found["Public"]


class CosignCli:
    """Construct through `authztools.toolchain.Toolchain`, which has checked the version."""

    def __init__(self, cosign: Path, runner: Runner, timeout: float) -> None:
        self._cosign = str(cosign)
        self._run = runner
        self._timeout = timeout

    def _call(self, *args: str) -> Completed:
        return self._run([self._cosign, *args], timeout=self._timeout)

    def signing_config_offline(self) -> dict[str, Any]:
        return parse_signing_config(
            self._call(
                "signing-config", "create", "--no-default-fulcio", "--no-default-rekor",
                "--no-default-tsa", "--no-default-oidc", "--out", "/dev/stdout",
            )
        )  # fmt: skip

    def attest_blob(self, statement: Mapping[str, Any], *, key: str | None = None) -> dict[str, Any]:
        """Sign `statement`. With `key`: offline (no transparency log). Without: keyless Sigstore."""
        with tempfile.TemporaryDirectory(prefix="authztools-") as d:
            st = Path(d) / "statement.json"
            st.write_text(json.dumps(dict(statement)))
            args = ["attest-blob", "--statement", str(st), "--bundle", "/dev/stdout", "--yes"]
            if key is not None:
                sc = Path(d) / "signing_config.json"
                sc.write_text(json.dumps(self.signing_config_offline()))
                args += ["--key", key, "--signing-config", str(sc)]
            return parse_attest(self._call(*args), statement)

    def verify_blob_attestation(
        self,
        blob: Path,
        bundle: Path,
        predicate_type: str,
        *,
        key: str | None = None,
        certificate_identity: str | None = None,
        certificate_oidc_issuer: str | None = None,
        certificate_identity_regexp: str | None = None,
        github_workflow_repository: str | None = None,
        github_workflow_ref: str | None = None,
        ignore_tlog: bool = False,
    ) -> VerifyResult:
        """Keyless: the certificate's identity (exact or a regexp) and issuer must match.
        A reusable workflow's certificate names the *called* workflow as its identity and
        the caller in the GitHub extensions, so `github_workflow_repository` and
        `github_workflow_ref` pin the caller's repository and ref."""
        args = ["verify-blob-attestation", "--bundle", str(bundle), "--type", predicate_type]
        if key is not None:
            if (
                certificate_identity
                or certificate_identity_regexp
                or certificate_oidc_issuer
                or github_workflow_repository
                or github_workflow_ref
            ):
                raise ValueError("certificate checks apply to keyless verification, not to --key")
            args += ["--key", key]
        else:
            if bool(certificate_identity) == bool(certificate_identity_regexp) or not certificate_oidc_issuer:
                raise ValueError(
                    "keyless verification needs the OIDC issuer and exactly one of the certificate "
                    "identity or identity regexp"
                )
            if certificate_identity:
                args += ["--certificate-identity", certificate_identity]
            else:
                args += ["--certificate-identity-regexp", str(certificate_identity_regexp)]
            args += ["--certificate-oidc-issuer", certificate_oidc_issuer]
            if github_workflow_repository:
                args += ["--certificate-github-workflow-repository", github_workflow_repository]
            if github_workflow_ref:
                args += ["--certificate-github-workflow-ref", github_workflow_ref]
        if ignore_tlog:
            args.append("--insecure-ignore-tlog")
        return parse_verify(self._call(*args, str(blob)))

    def generate_key_pair(self, prefix: Path) -> tuple[Path, Path]:
        """A key pair at `<prefix>.key` / `<prefix>.pub` (password from COSIGN_PASSWORD)."""
        return parse_generate_key_pair(self._call("generate-key-pair", "--output-key-prefix", str(prefix)))

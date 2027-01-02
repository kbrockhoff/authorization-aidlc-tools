"""Signed attestation of an audit report bundle (design §9; authztools-hxb).

An in-toto Statement v1 in a DSSE envelope, signed by `cosign` and written
as one line of `report.intoto.jsonl` (a Sigstore bundle):

- `predicateType`: PREDICATE_TYPE; `predicate`: the report itself;
- `subject`: `report.json` and every target plan, by SHA-256 of the file,
  so an apply pipeline can refuse a plan that has no passing attestation.

Signing: a key (file or KMS URI) signs offline, with no transparency log.
Without a key the signature is keyless (Sigstore, logged in Rekor) and needs
the CI's OIDC identity; locally it is refused rather than opening a browser.

Verification (`verify`): the bundle's signature against the expected key or
certificate identity (cosign), then every subject re-hashed in the bundle,
and the predicate compared with `report.json`.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from authztools.toolchain import Toolchain
from authztools.toolchain.cosign import STATEMENT_TYPE, decode_statement
from authztools.toolchain.errors import ToolOutputError

PREDICATE_TYPE = "https://github.com/kbrockhoff/authorization-aidlc-tools/attestation/authz-audit/v1"
ATTESTATION = "report.intoto.jsonl"
REPORT = "report.json"
# Environments that provide an ambient OIDC token cosign can use without a browser.
_OIDC_ENV = ("SIGSTORE_ID_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL")


class AttestationError(ValueError):
    """The report cannot be signed, or an attestation cannot be read."""


@dataclass(frozen=True)
class Signing:
    key: str | None = None  # key file or KMS URI; None: keyless (CI OIDC)
    identity: str | None = None  # expected certificate identity (keyless verification)
    issuer: str | None = None  # expected OIDC issuer (keyless verification)
    identity_regexp: str | None = None  # alternative to `identity` (keyless verification)
    github_repository: str | None = None  # caller repository, owner/name (reusable workflows)
    github_ref: str | None = None  # caller ref, e.g. refs/heads/main (reusable workflows)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def subjects(report: dict[str, Any], out: Path) -> list[str]:
    """`report.json` and every target plan, as paths relative to the bundle."""
    plans = sorted({str(i["path"]) for i in report.get("inputs", []) if i.get("role") == "target-plan"})
    for p in plans:
        if not _inside(out, p).is_file():
            raise AttestationError(f"target plan {p} is not a file inside the bundle")
    return [REPORT, *plans]


def check_deployed(
    subject: Sequence[dict[str, Any]], deployed: Sequence[tuple[Path, str | None]]
) -> list[str]:
    """Each deployed file must have the digest of an attested subject.

    The subject is named, or found by path suffix: `tenants/sales.abac.auto.tfvars.json`
    matches `plans/lakehouse/tenants/sales.abac.auto.tfvars.json`. A suffix matching no
    subject, or several, is a problem; so is a different digest."""
    digests = {str(s.get("name")): str(dict(s.get("digest", {})).get("sha256")) for s in subject}
    problems: list[str] = []
    for f, named in deployed:
        name = named
        if name is None:
            suffix = f.as_posix()
            while suffix.startswith("./"):  # only `./` segments: `.sales.abac...` keeps its dot
                suffix = suffix[2:]
            found = [n for n in digests if n == suffix or n.endswith("/" + suffix)]
            if len(found) != 1:
                problems.append(
                    f"{f}: {'no' if not found else 'more than one'} attested subject ends with {suffix!r}"
                    + (f" ({', '.join(found)})" if found else "; name it as PATH=SUBJECT")
                )
                continue
            name = found[0]
        if name not in digests:
            problems.append(f"{f}: {name} is not an attested subject")
        elif not f.is_file():
            problems.append(f"{f}: the deployed file is missing")
        elif _sha256(f) != digests[name]:
            problems.append(f"{f}: differs from the attested {name} (edited, stale or from another run)")
    return problems


def _inside(out: Path, rel: str) -> Path:
    p = (out / rel).resolve()
    if not p.is_relative_to(out.resolve()):
        raise AttestationError(f"subject {rel!r} is outside the bundle")
    return p


def _relative(out: Path, f: Path) -> str | None:
    """`f` as a subject name (POSIX path relative to the bundle), or None if outside it."""
    p = (f if f.is_absolute() else out / f).resolve()
    root = out.resolve()
    return p.relative_to(root).as_posix() if p.is_relative_to(root) else None


def statement(report: dict[str, Any], out: Path) -> dict[str, Any]:
    return {
        "_type": STATEMENT_TYPE,
        "subject": [
            {"name": n, "digest": {"sha256": _sha256(_inside(out, n))}} for n in subjects(report, out)
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": report,
    }


def check_can_sign(signing: Signing) -> None:
    """Fail before any work when the release profile could not sign at the end."""
    if signing.key is None and not any(os.environ.get(v) for v in _OIDC_ENV):
        raise AttestationError(
            "keyless signing needs a CI OIDC identity (SIGSTORE_ID_TOKEN or GitHub Actions id-token); "
            "set signing.key (a key file or KMS URI) to sign with a key"
        )
    if signing.key is not None and "://" not in signing.key and not Path(signing.key).is_file():
        raise AttestationError(f"signing key {signing.key} does not exist")


def sign(tc: Toolchain, report: dict[str, Any], out: Path, signing: Signing) -> Path:
    """Write `report.intoto.jsonl` for a bundle whose files are already written."""
    check_can_sign(signing)
    bundle = tc.cosign.attest_blob(statement(report, out), key=signing.key)
    path = out / ATTESTATION
    path.write_text(json.dumps(bundle, separators=(",", ":")) + "\n")
    return path


def verify(
    tc: Toolchain, out: Path, signing: Signing, require: Sequence[Path] = (),
    deployed: Sequence[tuple[Path, str | None]] = (),
) -> list[str]:  # fmt: skip
    """Problems found (empty: the attestation verifies and matches every file).

    `require`: files that must be attested subjects, such as the plan an apply
    job is about to deploy. Each must lie inside the bundle (relative paths are
    taken relative to it); its digest is checked with every other subject.

    `deployed`: files outside the bundle, as a consumer pipeline deploys them
    (such as a lakehouse repository's `tenants/<t>.abac.auto.tfvars.json`), each
    with the subject it must equal; see `check_deployed`."""
    path = out / ATTESTATION
    if not path.is_file():
        return [f"{ATTESTATION} is missing"]
    lines = [ln for ln in path.read_text().splitlines() if ln.strip()]
    if len(lines) != 1:
        return [f"{ATTESTATION} must hold exactly one attestation, found {len(lines)}"]
    try:
        st = decode_statement(cast("dict[str, Any]", json.loads(lines[0])))
    except (json.JSONDecodeError, ToolOutputError, AttributeError) as e:
        return [f"{ATTESTATION} is not a readable attestation: {e}"]
    problems: list[str] = []
    r = tc.cosign.verify_blob_attestation(
        out / REPORT, path, PREDICATE_TYPE, key=signing.key, certificate_identity=signing.identity,
        certificate_oidc_issuer=signing.issuer, certificate_identity_regexp=signing.identity_regexp,
        github_workflow_repository=signing.github_repository, github_workflow_ref=signing.github_ref,
        ignore_tlog=signing.key is not None,
    )  # fmt: skip
    if not r.verified:
        problems.append(f"signature: {r.message}")
    names = [str(s.get("name")) for s in cast("list[dict[str, Any]]", st.get("subject", []))]
    if REPORT not in names:
        problems.append(f"{REPORT} is not a subject")
    for f in require:
        rel = _relative(out, f)
        if rel is None:
            problems.append(f"{f}: outside the bundle, so it cannot be an attested subject")
        elif rel not in names:
            problems.append(f"{rel}: not an attested subject")
    for s in cast("list[dict[str, Any]]", st.get("subject", [])):
        name = str(s.get("name"))
        try:
            f = _inside(out, name)
        except AttestationError as e:
            problems.append(str(e))
            continue
        want = str(dict(s.get("digest", {})).get("sha256"))
        if not f.is_file():
            problems.append(f"{name}: missing from the bundle")
        elif _sha256(f) != want:
            problems.append(f"{name}: sha256 differs from the attestation")
    problems += check_deployed(cast("list[dict[str, Any]]", st.get("subject", [])), deployed)
    report: Any = json.loads((out / REPORT).read_text()) if (out / REPORT).is_file() else None
    if st.get("predicate") != report:
        problems.append("the attested predicate differs from report.json")
    return problems

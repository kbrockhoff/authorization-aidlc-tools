"""Signed audit report attestation (authztools-hxb; design §9)."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from authztools.cli import EXIT_UNSOUND, main
from authztools.report.attest import (
    ATTESTATION,
    PREDICATE_TYPE,
    AttestationError,
    Signing,
    check_can_sign,
    statement,
    subjects,
    verify,
)
from authztools.report.run import ReportError, generate, load_config
from authztools.toolchain import Completed, Toolchain, ToolOutputError
from authztools.toolchain.cosign import parse_attest, parse_signing_config, parse_verify
from golden_cases import REPO

R = REPO / "tests" / "fixtures" / "reference"
OIDC = ("SIGSTORE_ID_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL")


def c(stdout: str = "", stderr: str = "", rc: int = 0) -> Completed:
    return Completed(argv=("cosign",), returncode=rc, stdout=stdout, stderr=stderr)


# --------------------------------------------------------------------------- statement (offline)


def _bundle_dir(tmp_path: Path) -> tuple[dict[str, Any], Path]:
    (tmp_path / "plans" / "t").mkdir(parents=True)
    (tmp_path / "plans" / "t" / "plan.json").write_text("{}\n")
    report: dict[str, Any] = {
        "inputs": [
            {"path": "plans/t/plan.json", "role": "target-plan"},
            {"path": "tests/fixtures/policies.cedar", "role": "source-policy"},
        ]
    }
    (tmp_path / "report.json").write_text(json.dumps(report))
    return report, tmp_path


def test_statement_subjects_are_the_report_and_every_plan(tmp_path: Path) -> None:
    report, out = _bundle_dir(tmp_path)
    st = statement(report, out)
    assert st["predicateType"] == PREDICATE_TYPE and st["predicate"] == report
    assert [s["name"] for s in st["subject"]] == ["report.json", "plans/t/plan.json"]
    assert all(len(s["digest"]["sha256"]) == 64 for s in st["subject"])


def test_plan_outside_the_bundle_is_refused(tmp_path: Path) -> None:
    report, out = _bundle_dir(tmp_path)
    report["inputs"].append({"path": "../escape.json", "role": "target-plan"})
    with pytest.raises(AttestationError, match="outside the bundle"):
        subjects(report, out)


def test_keyless_needs_an_oidc_identity(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for v in OIDC:
        monkeypatch.delenv(v, raising=False)
    with pytest.raises(AttestationError, match="keyless signing needs a CI OIDC identity"):
        check_can_sign(Signing())
    with pytest.raises(AttestationError, match="does not exist"):
        check_can_sign(Signing(key=str(tmp_path / "missing.key")))
    check_can_sign(Signing(key="awskms:///alias/audit"))  # KMS URIs are not files
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://example.invalid/token")
    check_can_sign(Signing())


def test_verify_reports_a_missing_or_malformed_attestation(tmp_path: Path) -> None:
    tc = Toolchain({})  # never reached
    assert verify(tc, tmp_path, Signing(key="k.pub")) == [f"{ATTESTATION} is missing"]
    (tmp_path / ATTESTATION).write_text("{}\n{}\n")
    assert "exactly one attestation" in verify(tc, tmp_path, Signing(key="k.pub"))[0]
    (tmp_path / ATTESTATION).write_text('{"dsseEnvelope": {"payloadType": "text/plain"}}\n')
    assert "not a readable attestation" in verify(tc, tmp_path, Signing(key="k.pub"))[0]


# --------------------------------------------------------------------------- cosign parsers fail closed


STATEMENT: dict[str, Any] = {
    "_type": "https://in-toto.io/Statement/v1",
    "subject": [],
    "predicateType": "t",
    "predicate": {},
}


def _bundle(payload: dict[str, Any]) -> str:
    return json.dumps({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(json.dumps(payload).encode()).decode(),
            "signatures": [{"sig": "x"}],
        },
    })  # fmt: skip


WROTE = "Wrote bundle to file /dev/stdout\n"


def test_attest_accepts_its_own_statement() -> None:
    assert parse_attest(c(_bundle(STATEMENT), WROTE), STATEMENT)["mediaType"].endswith("bundle.v0.3+json")


@pytest.mark.parametrize(
    ("cp", "why"),
    [
        (c(_bundle({**STATEMENT, "predicate": {"x": 1}}), WROTE), "differs from the statement"),
        (c(_bundle(STATEMENT), "Signing artifact...\n"), "did not report the bundle"),
        (c("not json", WROTE), "invalid JSON"),
        (c(_bundle(STATEMENT), WROTE, rc=1), "exited 1"),
        (c(json.dumps({"mediaType": "other"}), WROTE), "mediaType"),
    ],
)
def test_attest_unrecognised_output_raises(cp: Completed, why: str) -> None:
    with pytest.raises(ToolOutputError, match=why):
        parse_attest(cp, STATEMENT)


def test_verify_parser() -> None:
    assert parse_verify(c("", "Verified OK\n")).verified
    r = parse_verify(c("", "Error: x\nerror during command execution: bad digest\n", rc=1))
    assert (r.verified, r.message) == (False, "bad digest")
    with pytest.raises(ToolOutputError, match="without 'Verified OK'"):
        parse_verify(c("", "ok?\n"))
    with pytest.raises(ToolOutputError, match="exited 2"):
        parse_verify(c("", "panic\n", rc=2))


def test_signing_config_must_be_offline() -> None:
    mt = "application/vnd.dev.sigstore.signingconfig.v0.2+json"
    assert parse_signing_config(c(json.dumps({"mediaType": mt, "rekorTlogConfig": {}})))["mediaType"] == mt
    online = {"mediaType": mt, "rekorTlogUrls": [{"url": "https://rekor.sigstore.dev"}]}
    with pytest.raises(ToolOutputError, match="not offline"):
        parse_signing_config(c(json.dumps(online)))


# --------------------------------------------------------------------------- real cosign


@pytest.fixture(scope="module")
def keys(cosign_toolchain: Toolchain, tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("COSIGN_PASSWORD", "")
        return cosign_toolchain.cosign.generate_key_pair(tmp_path_factory.mktemp("keys") / "audit")


@pytest.fixture(scope="module")
def signed(
    cosign_toolchain: Toolchain, keys: tuple[Path, Path], tmp_path_factory: pytest.TempPathFactory
) -> Path:
    out = tmp_path_factory.mktemp("signed")
    cfg = R / f".tmp-attest-{out.name}.yaml"
    cfg.write_text(
        (R / "authztools.yaml").read_text() + f"effective_access: false\nsigning: {{key: {keys[0]}}}\n"
    )
    try:
        with pytest.MonkeyPatch.context() as mp:
            mp.setenv("COSIGN_PASSWORD", "")
            generate(cosign_toolchain, load_config(cfg), out, profile="release")
    finally:
        cfg.unlink()
    return out


@pytest.mark.toolchain
def test_release_profile_writes_a_verifying_attestation(
    cosign_toolchain: Toolchain, keys: tuple[Path, Path], signed: Path
) -> None:
    line = (signed / ATTESTATION).read_text()
    assert line.count("\n") == 1 and json.loads(line)["mediaType"].endswith("bundle.v0.3+json")
    assert verify(cosign_toolchain, signed, Signing(key=str(keys[1]))) == []
    report = json.loads((signed / "report.json").read_text())
    assert all(t["name"] != "cosign" for t in report["toolchain"])


@pytest.mark.toolchain
def test_every_plan_is_a_subject(cosign_toolchain: Toolchain, keys: tuple[Path, Path], signed: Path) -> None:
    del cosign_toolchain, keys
    from authztools.toolchain.cosign import decode_statement  # noqa: PLC0415

    st = decode_statement(json.loads((signed / ATTESTATION).read_text()))
    names = {s["name"] for s in st["subject"]}
    assert {"report.json", "plans/aws-lf/lf-plan.json", "plans/aws-lf/terraform/main.tf.json",
            "plans/gcp-agent-gateway/uap-plan.json"} <= names  # fmt: skip


@pytest.mark.toolchain
def test_tampering_and_wrong_key_fail(
    cosign_toolchain: Toolchain, keys: tuple[Path, Path], signed: Path, tmp_path: Path
) -> None:
    import shutil  # noqa: PLC0415

    for target in ("report.json", "plans/aws-lf/lf-plan.json"):
        copy = tmp_path / target.replace("/", "_")
        shutil.copytree(signed, copy)
        f = copy / target
        f.write_text(f.read_text() + " ")
        problems = verify(cosign_toolchain, copy, Signing(key=str(keys[1])))
        assert any(f"{target}: sha256 differs" in p for p in problems), problems
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("COSIGN_PASSWORD", "")
        _, other = cosign_toolchain.cosign.generate_key_pair(tmp_path / "other")
    problems = verify(cosign_toolchain, signed, Signing(key=str(other)))
    assert len(problems) == 1 and problems[0].startswith("signature:")


@pytest.mark.toolchain
def test_cli_verify(
    cosign_toolchain: Toolchain, keys: tuple[Path, Path], signed: Path, tmp_path: Path
) -> None:
    del cosign_toolchain
    assert main(["attestation", "verify", "--bundle", str(signed), "--key", str(keys[1])]) == 0
    assert main(["attestation", "verify", "--bundle", str(tmp_path), "--key", str(keys[1])]) == EXIT_UNSOUND


@pytest.mark.toolchain
def test_dev_profile_does_not_sign_and_removes_a_stale_attestation(
    cosign_toolchain: Toolchain, tmp_path: Path
) -> None:
    (tmp_path / ATTESTATION).write_text("stale\n")
    cfg = R / f".tmp-attest-dev-{tmp_path.name}.yaml"
    cfg.write_text((R / "authztools.yaml").read_text() + "effective_access: false\nhygiene: false\n")
    try:
        generate(cosign_toolchain, load_config(cfg), tmp_path, profile="dev")
    finally:
        cfg.unlink()
    assert not (tmp_path / ATTESTATION).exists()


def test_release_refuses_before_running_without_a_way_to_sign(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for v in OIDC:
        monkeypatch.delenv(v, raising=False)
    with pytest.raises(ReportError, match="keyless signing needs"):
        generate(Toolchain({}), load_config(R / "authztools.yaml"), tmp_path, profile="release")


# ------------------------------------------------------- reusable-workflow identity (authztools-1bp.3)

KEYLESS = REPO / "tests" / "fixtures" / "cosign" / "keyless"  # signed by ci.yml's attest job on main
GH_ISSUER = "https://token.actions.githubusercontent.com"
GH_REPO = "kbrockhoff/authorization-aidlc-tools"
CI_IDENTITY = f"https://github.com/{GH_REPO}/.github/workflows/ci.yml@refs/heads/main"


def _argv(**kw: Any) -> list[str]:
    from authztools.toolchain.cosign import CosignCli  # noqa: PLC0415

    seen: list[list[str]] = []

    def runner(argv: Sequence[str], *, timeout: float | None) -> Completed:
        del timeout
        seen.append(list(argv))
        return c("", "Verified OK\n")

    CosignCli(Path("cosign"), runner, 1.0).verify_blob_attestation(Path("b"), Path("a"), "t", **kw)
    return seen[0]


def test_keyless_argv_pins_identity_and_caller() -> None:
    argv = _argv(
        certificate_identity_regexp=r"^https://github\.com/o/r/\.github/workflows/authz-check\.yml@refs/tags/v.*$",
        certificate_oidc_issuer=GH_ISSUER,
        github_workflow_repository="me/policy",
        github_workflow_ref="refs/heads/main",
    )
    assert "--certificate-identity" not in argv
    i = argv.index("--certificate-identity-regexp")
    assert argv[i + 1].startswith("^https://github")
    assert argv[argv.index("--certificate-github-workflow-repository") + 1] == "me/policy"
    assert argv[argv.index("--certificate-github-workflow-ref") + 1] == "refs/heads/main"
    assert "--insecure-ignore-tlog" not in argv


@pytest.mark.parametrize(
    "kw",
    [
        {"certificate_oidc_issuer": GH_ISSUER},  # no identity
        {
            "certificate_identity": "a",
            "certificate_identity_regexp": "b",
            "certificate_oidc_issuer": GH_ISSUER,
        },
        {"certificate_identity": "a"},  # no issuer
        {"key": "k.pub", "github_workflow_repository": "me/policy"},  # certificate checks with a key
        {"key": "k.pub", "certificate_oidc_issuer": GH_ISSUER},  # an issuer constraint with a key
    ],
)
def test_ambiguous_or_incomplete_verification_is_refused(kw: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        _argv(**kw)


def test_cli_refuses_mixed_or_incomplete_flags(tmp_path: Path) -> None:
    b = ["attestation", "verify", "--bundle", str(tmp_path)]
    assert main([*b, "--key", "k.pub", "--certificate-github-workflow-repository", "me/policy"]) == 2
    assert main([*b, "--certificate-identity", "x"]) == 2
    assert main([*b, "--certificate-identity", "x", "--certificate-identity-regexp", "y",
                 "--certificate-oidc-issuer", GH_ISSUER]) == 2  # fmt: skip


def _passing_tc() -> Toolchain:
    """A toolchain whose cosign accepts every signature, so only the subject checks decide."""
    from authztools.toolchain.results import ToolInfo  # noqa: PLC0415

    def runner(argv: Sequence[str], *, timeout: float | None) -> Completed:
        del argv, timeout
        return c("", "Verified OK\n")

    return Toolchain({"cosign": ToolInfo("cosign", "3.1.6", "cosign", "0" * 64)}, runner=runner)


def test_required_subjects(tmp_path: Path) -> None:
    import shutil  # noqa: PLC0415

    b = tmp_path / "bundle"
    shutil.copytree(KEYLESS, b)
    tc, s = _passing_tc(), Signing(key="k.pub")
    lf = Path("plans/aws-lf/terraform/main.tf.json")
    assert verify(tc, b, s, [lf, b / "plans/gcp-agent-gateway/uap-plan.json"]) == []
    assert verify(tc, b, s, [Path("plans/aws-agentcore/summary.json")]) == [
        "plans/aws-agentcore/summary.json: not an attested subject"
    ]
    assert "outside the bundle" in verify(tc, b, s, [tmp_path / "elsewhere.json"])[0]
    assert "outside the bundle" in verify(tc, b, s, [Path("../bundle/../x.json")])[0]
    (b / lf).write_text((b / lf).read_text() + " ")
    assert verify(tc, b, s, [lf]) == [f"{lf.as_posix()}: sha256 differs from the attestation"]


@pytest.mark.toolchain
def test_keyless_ci_bundle_verifies_with_caller_repository_and_ref(cosign_toolchain: Toolchain) -> None:
    ok = Signing(
        identity=CI_IDENTITY, issuer=GH_ISSUER, github_repository=GH_REPO, github_ref="refs/heads/main"
    )
    assert verify(cosign_toolchain, KEYLESS, ok, [Path("plans/aws-lf/lf-plan.json")]) == []
    rx = Signing(
        identity_regexp=rf"^https://github\.com/{GH_REPO}/\.github/workflows/ci\.yml@refs/heads/.+$",
        issuer=GH_ISSUER,
        github_repository=GH_REPO,
    )
    assert verify(cosign_toolchain, KEYLESS, rx) == []
    for wrong in (
        Signing(identity=CI_IDENTITY, issuer=GH_ISSUER, github_repository="someone/else"),
        Signing(identity=CI_IDENTITY, issuer=GH_ISSUER, github_ref="refs/heads/feature"),
    ):
        problems = verify(cosign_toolchain, KEYLESS, wrong)
        assert len(problems) == 1 and problems[0].startswith("signature:"), problems


# --------------------------------------------------------------------------- deployed files (ngl.11)


def test_deployed_files_must_equal_an_attested_subject(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil  # noqa: PLC0415

    b = tmp_path / "bundle"
    shutil.copytree(KEYLESS, b)
    repo = tmp_path / "repo"  # the consumer's checkout: its own copy of the plan, outside the bundle
    (repo / "terraform").mkdir(parents=True)
    deployed = repo / "terraform" / "main.tf.json"
    shutil.copy(b / "plans/aws-lf/terraform/main.tf.json", deployed)
    monkeypatch.chdir(repo)
    tc, s = _passing_tc(), Signing(key="k.pub")
    rel = Path("terraform/main.tf.json")
    assert verify(tc, b, s, deployed=[(rel, None)]) == []  # found by path suffix
    assert verify(tc, b, s, deployed=[(rel, "plans/aws-lf/terraform/main.tf.json")]) == []
    assert (
        "no attested subject ends with 'other.json'"
        in verify(tc, b, s, deployed=[(Path("other.json"), None)])[0]
    )
    assert "not an attested subject" in verify(tc, b, s, deployed=[(rel, "plans/x.json")])[0]
    deployed.write_text(deployed.read_text() + " ")  # edited after the report
    assert verify(tc, b, s, deployed=[(rel, None)]) == [
        "terraform/main.tf.json: differs from the attested plans/aws-lf/terraform/main.tf.json "
        "(edited, stale or from another run)"
    ]
    deployed.unlink()
    assert "the deployed file is missing" in verify(tc, b, s, deployed=[(rel, None)])[0]


def test_cli_deployed_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import shutil  # noqa: PLC0415

    from authztools import cli  # noqa: PLC0415

    b = tmp_path / "bundle"
    shutil.copytree(KEYLESS, b)
    (tmp_path / "main.tf.json").write_text("{}")
    monkeypatch.setattr(cli.Toolchain, "discover", staticmethod(lambda *a, **k: _passing_tc()))  # pyright: ignore[reportUnknownLambdaType]
    monkeypatch.chdir(tmp_path)
    argv = ["attestation", "verify", "--bundle", str(b), "--key", "k.pub", "--deployed", "main.tf.json"]
    assert main(argv) == EXIT_UNSOUND
    assert "differs from the attested plans/aws-lf/terraform/main.tf.json" in capsys.readouterr().out


@pytest.mark.toolchain
def test_signed_lakehouse_bundle_attests_the_tfvars(
    cosign_toolchain: Toolchain, keys: tuple[Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil  # noqa: PLC0415

    from authztools.toolchain.cosign import decode_statement  # noqa: PLC0415

    lh = REPO / "tests" / "fixtures" / "lakehouse"
    cfg = lh / f".tmp-attest-{tmp_path.name}.yaml"
    cfg.write_text((lh / "authztools.yaml").read_text() + f"signing: {{key: {keys[0]}}}\n")
    out = tmp_path / "out"
    try:
        with pytest.MonkeyPatch.context() as mp:
            mp.setenv("COSIGN_PASSWORD", "")
            generate(cosign_toolchain, load_config(cfg), out, profile="release")
    finally:
        cfg.unlink()
    st = decode_statement(json.loads((out / ATTESTATION).read_text()))
    tfvars = "plans/lakehouse/tenants/sales.abac.auto.tfvars.json"
    assert tfvars in {x["name"] for x in st["subject"]}
    # the lakehouse pipeline: its own copy, verified before terraform plan
    repo = tmp_path / "lakehouse-repo"
    (repo / "tenants").mkdir(parents=True)
    shutil.copy(out / tfvars, repo / "tenants" / "sales.abac.auto.tfvars.json")
    monkeypatch.chdir(repo)
    deployed = [(Path("tenants/sales.abac.auto.tfvars.json"), None)]
    assert verify(cosign_toolchain, out, Signing(key=str(keys[1])), deployed=deployed) == []


def test_deployed_suffix_keeps_leading_dots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PR #18 review: only `./` segments are dropped, so a dot-named tenant file is found."""
    from authztools.report.attest import check_deployed  # noqa: PLC0415

    f = tmp_path / ".sales.abac.auto.tfvars.json"
    f.write_text("{}\n")
    digest = hashlib.sha256(f.read_bytes()).hexdigest()
    subject = [{"name": "plans/lh/tenants/.sales.abac.auto.tfvars.json", "digest": {"sha256": digest}}]
    monkeypatch.chdir(tmp_path)
    assert check_deployed(subject, [(Path("./.sales.abac.auto.tfvars.json"), None)]) == []
    assert check_deployed(subject, [(Path(".sales.abac.auto.tfvars.json"), None)]) == []

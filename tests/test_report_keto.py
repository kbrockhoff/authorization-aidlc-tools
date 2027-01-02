"""Ory Keto as an `authztools report` target (authztools-1bp.17).

The ReBAC fixture's report config has one `kind: keto` target. The bundle
then carries the Keto plan (OPL, tuples, keto.yml) as attested subjects, so
an apply job can verify `tuples.json` before writing it.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from authztools.report.attest import Signing, verify
from authztools.report.run import ReportError, generate, load_config
from authztools.toolchain import Toolchain
from golden_cases import REPO

F = REPO / "tests" / "fixtures" / "rebac"
CONFIG = (F / "authztools.yaml").read_text()
EXPOSED, ACK = "KETO-WRITE-EXPOSED", "acknowledged:"


@pytest.fixture
def config(request: pytest.FixtureRequest) -> Iterator[Any]:
    """Write a variant of the fixture config next to it (paths are relative to the config)."""
    made: list[Path] = []

    def make(text: str) -> Path:
        p = F / f".tmp-keto-{request.node.name}-{len(made)}.yaml".replace("[", "-").replace("]", "")
        p.write_text(text)
        made.append(p)
        return p

    yield make
    for p in made:
        p.unlink(missing_ok=True)


def _report(out: Path) -> dict[str, Any]:
    return json.loads((out / "report.json").read_text())


@pytest.mark.toolchain
def test_keto_target_in_the_report(toolchain: Toolchain, tmp_path: Path) -> None:
    v = generate(toolchain, load_config(F / "authztools.yaml"), tmp_path, profile="dev")["verdict"]
    assert v["status"] == "pass", v
    r = _report(tmp_path)
    (t,) = r["targets"]
    assert (t["id"], t["kind"], t["soundness"]) == ("app-keto", "ory-keto", "I6.app-keto")
    assert {
        "plans/app-keto/tuples.json",
        "plans/app-keto/namespaces.keto.ts",
        "plans/app-keto/keto.yml",
    } <= set(t["plan"])
    assert [(u["rule"], u["reasons"], u["acknowledged"]) for u in t["untranslatable"]] == [
        ("R5.purge", ["request-context"], True)
    ]
    props = {p["id"]: (p["result"], p["assurance"]["level"]) for p in r["properties"]}
    assert props["I6.app-keto"] == ("holds", "proof") and props["K1"] == ("holds", "proof")
    trace = {(x["rule"], x["target"]): x["relation"] for x in r["traceability"]["links"]}
    assert trace[("R5.purge", "app-keto")] == "folded-fail-closed"
    assert trace[("R1.view", "app-keto")] == "exact"


@pytest.mark.toolchain
@pytest.mark.parametrize(
    ("accept", "status", "level"), [("", "fail", "error"), ("KETO-WRITE-EXPOSED", "pass", "note")]
)
def test_unsafe_deployed_config_fails_unless_accepted(
    toolchain: Toolchain, tmp_path: Path, config: Any, accept: str, status: str, level: str
) -> None:
    """The spike's keto.yml leaves the write API on all interfaces (KETO-WRITE-EXPOSED)."""
    text = CONFIG.replace("config: keto.yml", "config: spike-out/keto.yml")
    if accept:
        text = text.replace(
            "    config: spike-out/keto.yml", f"    config: spike-out/keto.yml\n    accept: [{accept}]"
        )
    v = generate(toolchain, load_config(config(text)), tmp_path, profile="dev")["verdict"]
    assert v["status"] == status
    (f,) = [f for f in _report(tmp_path)["findings"] if f["rule_id"].startswith("keto/")]
    assert (f["rule_id"], f["level"]) == ("keto/KETO-WRITE-EXPOSED", level)


@pytest.mark.toolchain
def test_signed_keto_bundle_attests_the_tuples(
    cosign_toolchain: Toolchain, tmp_path: Path, config: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COSIGN_PASSWORD", "")
    key, pub = cosign_toolchain.cosign.generate_key_pair(tmp_path / "k")
    out = tmp_path / "bundle"
    cfg = config(CONFIG + f"signing: {{key: {key}}}\n")
    generate(cosign_toolchain, load_config(cfg), out, profile="release")
    tuples = Path("plans/app-keto/tuples.json")
    assert verify(cosign_toolchain, out, Signing(key=str(pub)), [tuples]) == []
    (out / tuples).write_text((out / tuples).read_text().replace("]", ', {"extra": 1}]', 1))
    assert any(
        "tuples.json: sha256 differs" in p for p in verify(cosign_toolchain, out, Signing(key=str(pub)))
    )


@pytest.mark.parametrize(
    ("change", "why"),
    [
        (("config: keto.yml", "config: keto.yml\n    accept: [KETO-STRICT-OFF]"), "cannot accept"),
        (("acknowledged:", f"  other: {{kind: lakeformation, config: x.yaml, accept: [{EXPOSED}]}}\n{ACK}"),
         "accept applies to keto targets only"),
        (("acknowledged:", f"  second: {{kind: keto, config: keto.yml}}\n{ACK}"), "at most one keto target"),
        (("    config: keto.yml", "    # no config"), "the deployed keto.yml"),
    ],
)  # fmt: skip
def test_keto_target_config_is_validated(config: Any, change: tuple[str, str], why: str) -> None:
    text = CONFIG.replace(*change)
    assert text != CONFIG
    with pytest.raises(ReportError, match=why):
        load_config(config(text))


@pytest.mark.toolchain
def test_effective_access_lists_the_keto_target(toolchain: Toolchain, tmp_path: Path) -> None:
    """authztools-1bp.23: every grant the snapshot gives without request context is one Keto enforces
    (the live diff's only gaps read context.mfa), so every row lists the Keto target."""
    generate(toolchain, load_config(F / "authztools.yaml"), tmp_path, profile="dev")
    rows = [g for p in _report(tmp_path)["effective_access"]["principals"] for g in p["grants"]]
    assert rows and all("app-keto" in g["enforced_on"] for g in rows)


@pytest.mark.toolchain
def test_enforced_on_follows_the_tuples(toolchain: Toolchain) -> None:
    """Without tuples Keto allows nothing that needs a relationship: no row may claim it."""
    from authztools.report.run import _enforced_on, _Plans  # pyright: ignore[reportPrivateUsage]  # noqa: PLC0415
    from authztools.translate.keto import translate  # noqa: PLC0415

    cfg = load_config(F / "authztools.yaml")
    kt = translate(toolchain, cfg.schema, cfg.policies, cfg.entities, prove=False)
    on = _enforced_on(_Plans(kt=[("app-keto", kt)]))
    assert on('User::"dave"', 'Document::"budget"', "Document", ["edit"]) == ["app-keto"]  # owner
    kt.tuples = []
    on = _enforced_on(_Plans(kt=[("app-keto", kt)]))
    assert on('User::"dave"', 'Document::"budget"', "Document", ["edit"]) == []
    assert on('Group::"sales"', 'Document::"budget"', "Document", ["view"]) == []  # not a principal type


@pytest.mark.toolchain
def test_enforced_on_is_per_action(toolchain: Toolchain) -> None:
    """authztools-1bp.26 (review): a target that enforces one action of a grant is not credited
    with the others; the grant row lists only targets that enforce every action."""
    from authztools.report.build import effective_access  # noqa: PLC0415

    cfg = load_config(F / "authztools.yaml")
    schema = toolchain.cedar.translate_schema(cfg.schema)

    def only_view(principal: str, resource: str, rtype: str, actions: list[str]) -> list[str]:
        del principal, resource, rtype
        return ["T"] if actions == ["view"] else []

    ea = effective_access(toolchain, schema, cfg.policies, cfg.entities, only_view, F)
    rows = [g for p in ea["principals"] for g in p["grants"]]
    mixed = [g for g in rows if {a["action"] for a in g["actions"]} > {"view"}]
    assert mixed and all(g["enforced_on"] == [] for g in mixed)
    for g in rows:
        for a in g["actions"]:
            assert a["enforced_on"] == (["T"] if a["action"] == "view" else [])
    assert all(g["enforced_on"] == ["T"] for g in rows if [a["action"] for a in g["actions"]] == ["view"])

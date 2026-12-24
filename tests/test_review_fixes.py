"""Regressions for the PR #3 review findings (authztools-uzs, -vph, -dpy, -90p, -qbo)."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from authztools.cli import EXIT_UNSOUND, main
from authztools.report.build import compliance_status
from authztools.report.jcs import canonical
from authztools.toolchain import KetoClient, ProofStatus, Toolchain
from authztools.translate.agentcore.translator import AgentCoreError
from authztools.translate.agentcore.translator import translate as translate_agentcore
from authztools.translate.keto import KetoTranslation, translate
from authztools.translate.keto.apply import ApplyError, plan
from authztools.translate.keto.live import diff, drift
from authztools.verify.invariants import tpe_envelope
from golden_cases import REPO

R = REPO / "tests" / "fixtures" / "reference"
F = REPO / "tests" / "fixtures" / "rebac"


# --------------------------------------------------------------------------- report (offline)


def test_jcs_keeps_every_significant_digit() -> None:
    assert canonical(1.23456789e-6) == "0.00000123456789"
    assert canonical(1.23456789e-6) != canonical(1e-6)
    assert canonical(123456789012345680000.0) == "123456789012345680000"
    assert canonical(1e-7) == "1e-7"


def test_compliance_applies_the_required_assurance_to_target_references() -> None:
    report: dict[str, Any] = {
        "properties": [{"id": "I6.g", "result": "holds", "meets_requirement": False}],
        "targets": [{"id": "g", "soundness": "I6.g"}],
    }
    mapping = {"framework": "X", "controls": [{"control": "C1", "evidence": ["g"]}]}
    c = compliance_status({"path": "m.yaml", "mapping": mapping}, report)
    assert c["controls"][0]["evidence_status"] == "failing"


# --------------------------------------------------------------------------- verify


@pytest.mark.toolchain
def test_tpe_allow_envelope_permits(toolchain: Toolchain, tmp_path: Path) -> None:
    spec = {"principal_type": "User", "action": "read", "resource_type": "Table",
            "principal_eid": "sales_analyst_us", "resource_eid": "sales.orders"}  # fmt: skip
    out = tpe_envelope(toolchain, R / "schema.cedarschema", R / "policies.cedar", R / "entities.json", spec,
                       tmp_path / "e.cedar")  # fmt: skip
    assert "permit (principal, action, resource);" in out.read_text()


@pytest.mark.toolchain
def test_verify_bundle_keeps_tpe_envelopes_for_replay(toolchain: Toolchain, tmp_path: Path) -> None:
    del toolchain
    bundle = tmp_path / "b"
    args = ["verify", "--schema", str(R / "schema.cedarschema"), "--policies",
            str(R / "defects" / "X3" / "policies.cedar"), "--entities", str(R / "entities.json"),
            "--invariants", str(R / "invariants.yaml"), "--bundle", str(bundle)]  # fmt: skip
    assert main(args) == EXIT_UNSOUND
    cxs = sorted((bundle / "evidence" / "counterexamples").glob("cx-I3-*.json"))
    assert cxs, "the refuted TPE-derived invariant must leave a replayable counterexample"
    assert main(["explain", "--bundle", str(bundle), "--counterexample", cxs[0].stem]) == 0


# --------------------------------------------------------------------------- Keto


def _variant(tmp: Path, extra: str) -> Path:
    p = tmp / "policies.cedar"
    p.write_text((F / "policies.cedar").read_text() + "\n" + extra + "\n")
    return p


@pytest.mark.toolchain
def test_keto_folds_materialised_leaves_that_read_the_action(toolchain: Toolchain, tmp_path: Path) -> None:
    pol = _variant(tmp_path, '@id("X.edit")\nforbid (principal, action, resource)\n'
                   'when { action == Action::"edit" && resource.classification == "secret" };')  # fmt: skip
    t = translate(toolchain, F / "schema.cedarschema", pol, F / "entities.json", prove=False)
    assert any(f.rule == "X.edit" and f.reason == "reads the action" for f in t.foldings)
    assert not any(m.rule == "X.edit" for m in t.materialised)


@pytest.mark.toolchain
def test_keto_gap_is_explained_only_if_the_fail_closed_translation_denies(
    keto_toolchain: Toolchain, tmp_path: Path
) -> None:
    """An ordinary purge permit next to the folded R5.purge: its depth-exhaustion denies stay unexplained."""
    rule = '@id("X.purge")\npermit (principal, action == Action::"purge", resource is Document)\n'
    pol = _variant(tmp_path, rule + "when { principal in resource.editor };")  # fmt: skip
    t = translate(keto_toolchain, F / "schema.cedarschema", pol, F / "entities.json", prove=False)
    r = diff(keto_toolchain, replace(t, max_read_depth=5), F / "schema.cedarschema", pol, F / "entities.json")
    assert any(g.action == "purge" for g in r.unexplained_gaps)


@pytest.fixture
def live(keto_toolchain: Toolchain) -> Any:
    t = translate(
        keto_toolchain, F / "schema.cedarschema", F / "policies.cedar", F / "entities.json", prove=False
    )
    f = t.files()
    names = ["User", "Group", *t.encoding.namespaces]
    with keto_toolchain.keto_server(f["keto.yml"], f["namespaces.keto.ts"], names) as k:
        k.write(x.to_json() for x in t.tuples)
        yield k, t


@pytest.mark.toolchain
def test_drift_scans_namespaces_the_translation_no_longer_has(
    live: tuple[KetoClient, KetoTranslation],
) -> None:
    keto, t = live
    enc = replace(t.encoding, actions={n: a for n, a in t.encoding.actions.items() if n != "Folder"})
    gone = replace(t, encoding=enc, tuples=[x for x in t.tuples if x.namespace != "Folder"])
    items = drift(keto, gone).items
    assert items and all(i.tuple["namespace"] == "Folder" and i.kind == "excess-grant" for i in items)


@pytest.mark.toolchain
def test_mixed_polarity_drift_fails_open_and_apply_refuses(live: tuple[KetoClient, KetoTranslation]) -> None:
    keto, t = live
    assert t.polarity[("Document", "banned")] == frozenset({True})
    mixed = replace(t, polarity={**t.polarity, ("Document", "viewer"): frozenset({False, True})})
    keto.write([{"namespace": "Document", "object": "notes", "relation": "viewer", "subject_id": "zed"}])
    kinds = {(i.kind, i.fails_open) for i in drift(keto, mixed).items}
    assert kinds == {("excess-mixed", True)}
    with pytest.raises(ApplyError, match=r"Document\.viewer"):
        plan(keto, mixed)


# --------------------------------------------------------------------------- AgentCore


def _ac(tc: Toolchain, tmp: Path, extra: str) -> Any:
    p = tmp / "policies.cedar"
    p.write_text((R / "policies.cedar").read_text() + "\n" + extra + "\n")
    return translate_agentcore(tc, R / "schema.cedarschema", p, (R / "agentcore.yaml").read_text())


@pytest.mark.toolchain
def test_all_action_forbid_reaches_target_and_bridge(toolchain: Toolchain, tmp_path: Path) -> None:
    t = _ac(toolchain, tmp_path, '@id("Z1")\nforbid (principal, action, resource);')
    assert "crm___lookup_customer" in t.agent_tools["Z1"]
    assert '@id("ac.Z1")' in t.policies()
    assert t.i6 is ProofStatus.PROVED


@pytest.mark.toolchain
def test_mixed_action_list_covers_its_tools(toolchain: Toolchain, tmp_path: Path) -> None:
    t = _ac(toolchain, tmp_path, '@id("Z3")\nforbid (principal, action in [Action::"read", '
            'Action::"crm___lookup_customer"], resource);')  # fmt: skip
    assert t.agent_tools["Z3"] == ["crm___lookup_customer"]
    assert t.i6 is ProofStatus.PROVED


@pytest.mark.toolchain
def test_principal_scoped_agent_rule_is_refused(toolchain: Toolchain, tmp_path: Path) -> None:
    with pytest.raises(AgentCoreError, match="principal scope"):
        _ac(toolchain, tmp_path, '@id("Z2")\npermit (principal == User::"alice", '
            'action == Action::"crm___lookup_customer", resource);')  # fmt: skip


# --------------------------------------------------------------------------- probe IAM (offline)


def test_probe_role_cannot_tag_or_delete_resources_marked_never_delete() -> None:
    doc = json.loads((REPO / "tools" / "probes" / "iam" / "permissions-policy.json").read_text())
    denied: set[str] = set()
    for s in doc["Statement"]:
        # The whole Condition: an extra operator (say aws:ViaAWSService) would
        # narrow the Deny so the role's own calls escape it.
        cond = s.get("Condition", {})
        if (
            s["Effect"] == "Deny"
            and s["Resource"] == "*"
            and cond == {"StringEquals": {"aws:ResourceTag/bc-deletiondate": "never"}}
        ):
            denied |= {s["Action"]} if isinstance(s["Action"], str) else set(s["Action"])
    assert {
        "bedrock-agentcore:TagResource",
        "bedrock-agentcore:UntagResource",
        "bedrock-agentcore:DeleteGateway",
        "bedrock-agentcore:DeletePolicyEngine",
    } <= denied


def test_probe_role_can_only_tag_with_the_ephemeral_request_tags() -> None:
    # TagResource is not limited by ARN (the deployed role needed it widened,
    # see tools/probes/iam/README.md), so every grant must require both tags.
    doc = json.loads((REPO / "tools" / "probes" / "iam" / "permissions-policy.json").read_text())
    grants = 0
    for s in doc["Statement"]:
        actions = [s["Action"]] if isinstance(s["Action"], str) else s["Action"]
        if s["Effect"] == "Allow" and "bedrock-agentcore:TagResource" in actions:
            grants += 1
            tags = s.get("Condition", {}).get("StringEquals", {})
            assert tags.get("aws:RequestTag/ephemeral") == "true"
            assert tags.get("aws:RequestTag/project") == "authorization-aidlc-tools"
    assert grants

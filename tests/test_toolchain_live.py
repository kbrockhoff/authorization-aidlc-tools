"""Acceptance checks for authztools-9hf against the real pinned tools."""

from __future__ import annotations

import pytest

from authztools.toolchain import ProofStatus, Toolchain
from golden_cases import REPO

pytestmark = pytest.mark.toolchain

REF = REPO / "tests" / "fixtures" / "reference"
READ_COLUMN = ("User", 'Action::"read"', "Column")


def test_proves_I1_on_reference_policy(toolchain: Toolchain) -> None:
    r = toolchain.cedar.implies(
        READ_COLUMN, REF / "schema.cedarschema", REF / "policies.cedar", REF / "I1_pii.cedar"
    )
    assert r.status is ProofStatus.PROVED
    assert r.passed
    assert r.counterexample is None


def test_classifies_seeded_I1_defect_as_refuted(toolchain: Toolchain) -> None:
    r = toolchain.cedar.implies(
        READ_COLUMN,
        REF / "schema.cedarschema",
        REF / "defects" / "no_pii_forbid.cedar",
        REF / "I1_pii.cedar",
    )
    assert r.status is ProofStatus.REFUTED
    assert not r.passed
    cex = r.counterexample
    assert cex is not None
    assert (cex.principal, cex.action, cex.resource) == ('User::""', 'Action::"read"', 'Column::""')
    # The witness is exactly the I1 violation: a PII column read without pii_access.
    col = cex.entity('Column::""')
    user = cex.entity('User::""')
    assert col is not None and "pii: true," in col.body
    assert user is not None and "pii_access: false," in user.body


def test_toolchain_info_records_pins_and_digests(toolchain: Toolchain) -> None:
    info = {t.name: t for t in toolchain.info()}
    assert {n: t.version for n, t in info.items()} == {"cedar": "4.15.0", "cvc5": "1.3.1", "dogwood": "1.2.1"}
    assert info["cedar"].features == ("analyze", "experimental")
    assert all(len(t.sha256) == 64 for t in info.values())

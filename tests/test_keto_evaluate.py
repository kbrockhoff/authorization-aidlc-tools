"""The offline Keto evaluator agrees with a running Keto (authztools-1bp.23).

The report uses it to say which grants the Keto target enforces. Agreement
is checked request by request against the pinned Keto serving the same OPL
and tuples, over every principal x object x action of the ReBAC snapshots.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from authztools.toolchain import KetoCheck, Toolchain
from authztools.translate.keto import translate
from authztools.translate.keto.evaluate import Evaluator
from authztools.translate.keto.live import _keto_namespaces, requests  # pyright: ignore[reportPrivateUsage]
from authztools.translate.keto.model import KetoTuple, SubjectSet
from golden_cases import REPO

FIXTURES = REPO / "tests" / "fixtures"


def _src(name: str) -> tuple[Path, Path, Path]:
    d = FIXTURES / name
    return d / "schema.cedarschema", d / "policies.cedar", d / "entities.json"


@pytest.mark.toolchain
@pytest.mark.parametrize("fixture", ["rebac", "rebac-derived"])
def test_agrees_with_a_running_keto(keto_toolchain: Toolchain, fixture: str) -> None:
    schema, policies, entities = _src(fixture)
    if not entities.exists():
        pytest.skip(f"{fixture} has no entities.json")
    t = translate(keto_toolchain, schema, policies, entities, prove=False)
    ev = Evaluator(t)
    ents: list[dict[str, Any]] = json.loads(entities.read_text())
    files = t.files()
    seen: set[tuple[str, str, str, str]] = set()
    disagree: list[tuple[str, str, str, str, bool, str]] = []
    allowed = 0
    with keto_toolchain.keto_server(
        files["keto.yml"], files["namespaces.keto.ts"], _keto_namespaces(t)
    ) as keto:
        keto.write(x.to_json() for x in t.tuples)
        for u, act, ns, obj, _ in requests(t, ents):
            if (u, act, ns, obj) in seen:  # context does not reach Keto
                continue
            seen.add((u, act, ns, obj))
            k = keto.check(ns, obj, act, u)
            assert k.outcome is not KetoCheck.ERROR, k.detail
            mine = ev.allows(u, act, ns, obj)
            allowed += mine
            if mine != (k.outcome is KetoCheck.ALLOW):
                disagree.append((u, act, ns, obj, mine, k.outcome.value))
    assert disagree == [], disagree[:10]
    assert allowed > 0 and len(seen) > allowed  # both decisions occur


def _t(**kw: Any) -> KetoTuple:
    return KetoTuple(**kw)


@pytest.mark.toolchain
def test_nested_groups_and_cycles(keto_toolchain: Toolchain) -> None:
    t = translate(keto_toolchain, *_src("rebac"), prove=False)
    ev = Evaluator(t)
    # a membership reached only through two subject sets, and a cycle that must terminate
    ev.t.tuples = [
        _t(
            namespace="Group", object="a", relation="members", subject_set=SubjectSet("Group", "b", "members")
        ),
        _t(
            namespace="Group", object="b", relation="members", subject_set=SubjectSet("Group", "c", "members")
        ),
        _t(namespace="Group", object="c", relation="members", subject_id="zed"),
        _t(
            namespace="Group", object="c", relation="members", subject_set=SubjectSet("Group", "a", "members")
        ),
    ]
    ev = Evaluator(ev.t)
    assert ev.includes(SubjectSet("Group", "a", "members"), "zed")
    assert not ev.includes(SubjectSet("Group", "a", "members"), "yan")

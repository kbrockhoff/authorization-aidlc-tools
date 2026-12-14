"""Golden cases for the toolchain adapter.

Each case is one adapter call on fixture files (paths relative to the
repo root). tests/golden/<case>.json records the exact argv, the raw tool
output and the parsed result. Two tests use them:

- test_golden_replay: feeds the recorded output back through the adapter
  (no binaries needed) and checks argv and parsed result. Pins the parsers.
- test_golden_live (marker `toolchain`): runs the real tools and checks the
  parsed result still matches. An upgrade that changes a format fails here.

Regenerate after a deliberate pin upgrade, then review the diff:

    uv run python tests/regenerate_golden.py
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import asdict, is_dataclass
from enum import Enum
from pathlib import Path
from typing import Any, cast

from authztools.toolchain import Completed, Runner, Toolchain, ToolchainError

REPO = Path(__file__).resolve().parent.parent
GOLDEN_DIR = REPO / "tests" / "golden"
REF = Path("tests/fixtures/reference")
SYM = Path("tests/fixtures/symcc")
SCHEMA = REF / "schema.cedarschema"
POLICIES = REF / "policies.cedar"
ENTITIES = REF / "entities.json"

READ_COLUMN = ("User", 'Action::"read"', "Column")
READ_TABLE = ("User", 'Action::"read"', "Table")
DROP_TABLE = ("User", 'Action::"drop"', "Table")

Case = Callable[[Toolchain], Any]

CASES: dict[str, Case] = {
    # --- symcc: one case per query kind, both verdicts where cheap
    "symcc_implies_I1_proved": lambda tc: tc.cedar.implies(
        READ_COLUMN, SCHEMA, POLICIES, REF / "I1_pii.cedar"
    ),
    "symcc_implies_I1_proved_json_schema": lambda tc: tc.cedar.implies(
        READ_COLUMN, REF / "schema.json", POLICIES, REF / "I1_pii.cedar"
    ),
    "symcc_implies_I1_refuted_seeded": lambda tc: tc.cedar.implies(
        READ_COLUMN, SCHEMA, REF / "defects" / "no_pii_forbid.cedar", REF / "I1_pii.cedar"
    ),
    "symcc_implies_refuted_no_cex": lambda tc: tc.cedar.symcc(
        "implies",
        READ_COLUMN,
        SCHEMA,
        SYM / "clearance_gt0.cedar",
        SYM / "clearance_gt1.cedar",
        counterexample=False,
    ),
    "symcc_always_denies_I5_proved": lambda tc: tc.cedar.always_denies(DROP_TABLE, SCHEMA, POLICIES),
    "symcc_always_denies_refuted": lambda tc: tc.cedar.symcc(
        "always-denies", READ_TABLE, SCHEMA, POLICIES, counterexample=False
    ),
    "symcc_always_allows_proved": lambda tc: tc.cedar.symcc(
        "always-allows", READ_COLUMN, SCHEMA, SYM / "permit_all.cedar"
    ),
    "symcc_equivalent_proved": lambda tc: tc.cedar.equivalent(READ_COLUMN, SCHEMA, POLICIES, POLICIES),
    "symcc_disjoint_proved": lambda tc: tc.cedar.symcc(
        "disjoint", READ_COLUMN, SCHEMA, SYM / "clearance_gt0.cedar", SYM / "forbid_all.cedar"
    ),
    "symcc_never_errors_proved": lambda tc: tc.cedar.never_errors(READ_COLUMN, SCHEMA, REF / "I1_pii.cedar"),
    "symcc_always_matches_proved": lambda tc: tc.cedar.symcc(
        "always-matches", READ_COLUMN, SCHEMA, SYM / "forbid_all.cedar"
    ),
    "symcc_never_matches_refuted": lambda tc: tc.cedar.symcc(
        "never-matches", READ_COLUMN, SCHEMA, SYM / "forbid_all.cedar", counterexample=False
    ),
    "symcc_matches_equivalent_proved": lambda tc: tc.cedar.symcc(
        "matches-equivalent", READ_COLUMN, SCHEMA, SYM / "clearance_gt0.cedar", SYM / "clearance_gt0.cedar"
    ),
    "symcc_matches_implies_proved": lambda tc: tc.cedar.symcc(
        "matches-implies", READ_COLUMN, SCHEMA, SYM / "clearance_gt1.cedar", SYM / "clearance_gt0.cedar"
    ),
    "symcc_matches_disjoint_refuted": lambda tc: tc.cedar.symcc(
        "matches-disjoint",
        READ_COLUMN,
        SCHEMA,
        SYM / "clearance_gt0.cedar",
        SYM / "clearance_gt1.cedar",
        counterexample=False,
    ),
    "symcc_error_ill_typed": lambda tc: tc.cedar.implies(
        READ_COLUMN, SCHEMA, SYM / "ill_typed.cedar", REF / "I1_pii.cedar"
    ),
    # --- authorize
    "authorize_allow": lambda tc: tc.cedar.authorize(
        POLICIES,
        ENTITIES,
        'User::"sales_analyst_us"',
        'Action::"read"',
        'Table::"sales.orders"',
        schema=SCHEMA,
    ),
    "authorize_deny_forbid": lambda tc: tc.cedar.authorize(
        POLICIES,
        ENTITIES,
        'User::"sales_analyst_us"',
        'Action::"drop"',
        'Table::"sales.orders"',
        schema=SCHEMA,
    ),
    "authorize_deny_no_policy": lambda tc: tc.cedar.authorize(
        POLICIES,
        ENTITIES,
        'User::"sales_analyst_us"',
        'Action::"read"',
        'Table::"finance.ledger"',
        schema=SCHEMA,
    ),
    "authorize_deny_eval_errors": lambda tc: tc.cedar.authorize(
        POLICIES,
        ENTITIES,
        'User::"nobody"',
        'Action::"read"',
        'Table::"sales.orders"',
        schema=SCHEMA,
    ),
    # --- run-tests (batch authorize): allow with reasons, deny, and evaluation errors
    "authorize_batch_reference": lambda tc: tc.cedar.authorize_batch(
        POLICIES,
        ENTITIES,
        [
            ('User::"sales_analyst_us"', 'Action::"read"', 'Table::"sales.orders"'),
            ('User::"sales_analyst_us"', 'Action::"read"', 'Table::"finance.ledger"'),
            ('User::"sales_contractor"', 'Action::"read"', 'Table::"sales.customers"'),
            ('User::"nobody"', 'Action::"read"', 'Table::"sales.orders"'),
        ],
    ),
    # --- tpe
    "tpe_unknown_principal": lambda tc: tc.cedar.tpe(
        SCHEMA, POLICIES, ENTITIES, "User", 'Action::"read"', "Table", resource_eid="sales.customers"
    ),
    "tpe_allow": lambda tc: tc.cedar.tpe(
        SCHEMA,
        POLICIES,
        ENTITIES,
        "User",
        'Action::"read"',
        "Table",
        principal_eid="sales_analyst_us",
        resource_eid="sales.orders",
    ),
    "tpe_deny": lambda tc: tc.cedar.tpe(
        SCHEMA,
        POLICIES,
        ENTITIES,
        "User",
        'Action::"drop"',
        "Table",
        principal_eid="sales_analyst_us",
        resource_eid="sales.orders",
    ),
    # --- validate
    "validate_ok": lambda tc: tc.cedar.validate(SCHEMA, POLICIES),
    "validate_ill_typed": lambda tc: tc.cedar.validate(SCHEMA, SYM / "ill_typed.cedar"),
    # --- translate
    "translate_policy_I1": lambda tc: tc.cedar.translate_policy(REF / "I1_pii.cedar"),
    "translate_policy_syntax_error": lambda tc: tc.cedar.translate_policy(SYM / "syntax_error.cedar"),
    "translate_schema_reference": lambda tc: tc.cedar.translate_schema(SCHEMA),
    # --- dogwood
    "dogwood_check_parse_ok": lambda tc: tc.dogwood.check_parse(REF / "policies.dw"),
    "dogwood_check_parse_syntax_error": lambda tc: tc.dogwood.check_parse(SYM / "syntax_error.dw"),
    "dogwood_lower_reference": lambda tc: tc.dogwood.lower(REF / "policies.dw", REF / "dogwood.cedarschema"),
    "dogwood_lower_syntax_error": lambda tc: tc.dogwood.lower(
        SYM / "syntax_error.dw", REF / "dogwood.cedarschema"
    ),
}

# Placeholders used for the tool paths in recorded argv.
FAKE_TOOLS = {"cedar": "<cedar>", "cvc5": "<cvc5>", "dogwood": "<dogwood>"}
_TMP_FILE = re.compile(r"^.*/authztools-[^/]+/(?P<name>\w+\.json)$")
_DROP_KEYS = {"seconds"}  # wall-clock, not part of the format


def jsonable(v: Any) -> Any:
    if isinstance(v, Enum):
        return v.value
    if is_dataclass(v) and not isinstance(v, type):
        return jsonable(asdict(v))
    if isinstance(v, dict):
        d = cast("dict[object, object]", v)
        return {str(k): jsonable(x) for k, x in d.items() if k not in _DROP_KEYS}
    if isinstance(v, list | tuple):
        return [jsonable(x) for x in cast("Sequence[object]", v)]
    return v


def run_case(case: Case, tc: Toolchain) -> Any:
    """Parsed result of a case, as JSON-able data; adapter exceptions are data too."""
    try:
        return jsonable(case(tc))
    except ToolchainError as e:
        return {"raises": type(e).__name__, "message": str(e)}


def normalize_argv(argv: Sequence[str], tool_paths: dict[str, str]) -> list[str]:
    rev = {v: f"<{k}>" for k, v in tool_paths.items()}
    return [f"<tmp>/{m['name']}" if (m := _TMP_FILE.match(a)) else rev.get(a, a) for a in argv]


class RecordingRunner:
    def __init__(self, inner: Runner, tool_paths: dict[str, str]) -> None:
        self.inner = inner
        self.tool_paths = tool_paths
        self.calls: list[dict[str, Any]] = []

    def __call__(self, argv: Sequence[str], *, timeout: float | None) -> Completed:
        c = self.inner(argv, timeout=timeout)
        self.calls.append(
            {
                "argv": normalize_argv(argv, self.tool_paths),
                "returncode": c.returncode,
                "stdout": c.stdout,
                "stderr": c.stderr,
                "timed_out": c.timed_out,
            }
        )
        return c


class ReplayRunner:
    """Returns recorded output; fails the test if the adapter's argv changed."""

    def __init__(self, calls: list[dict[str, Any]]) -> None:
        self.calls = list(calls)

    def __call__(self, argv: Sequence[str], *, timeout: float | None) -> Completed:
        del timeout
        if not self.calls:
            raise AssertionError(f"unexpected extra call {list(argv)}")
        rec = self.calls.pop(0)
        got = normalize_argv(argv, FAKE_TOOLS)
        if got != rec["argv"]:
            raise AssertionError(f"argv changed:\n  recorded {rec['argv']}\n  now      {got}")
        return Completed(
            argv=tuple(argv),
            returncode=rec["returncode"],
            stdout=rec["stdout"],
            stderr=rec["stderr"],
            timed_out=rec["timed_out"],
        )


def golden_path(name: str) -> Path:
    return GOLDEN_DIR / f"{name}.json"


def load_golden(name: str) -> dict[str, Any]:
    return json.loads(golden_path(name).read_text())

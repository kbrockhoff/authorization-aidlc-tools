"""`cedar` CLI (cedar-policy-cli 4.15.0, features analyze+experimental).

Parsers are strict and classify by output, not exit code alone: `cedar
symcc` exits 0 on DOES NOT HOLD. Output that does not match the known
format exactly is an `error` result (or `ToolOutputError`), never a pass.
The format is pinned by tests/golden.
"""

from __future__ import annotations

import json
import re
import tempfile
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from authztools.toolchain._json import as_object
from authztools.toolchain.errors import InputRejectedError, ToolOutputError
from authztools.toolchain.results import (
    AuthorizeResult,
    CexEntity,
    Counterexample,
    Decision,
    Diagnostic,
    ProofResult,
    ProofStatus,
    Residual,
    TpeResult,
    ValidateResult,
)
from authztools.toolchain.runner import Completed, Runner

Env = tuple[str, str, str]  # (principal type, action uid, resource type)

# symcc subcommand -> (claim text printed by 4.15.0, file flags it takes)
SYMCC_QUERIES: dict[str, tuple[str, tuple[str, ...]]] = {
    "never-errors": ("Policy never errors", ("-p",)),
    "always-matches": ("Policy always matches", ("-p",)),
    "never-matches": ("Policy never matches", ("-p",)),
    "matches-equivalent": ("Policies have equivalent match conditions", ("--policy1", "--policy2")),
    "matches-implies": ("Policy1 match implies Policy2 match", ("--policy1", "--policy2")),
    "matches-disjoint": ("Policies have disjoint match conditions", ("--policy1", "--policy2")),
    "always-allows": ("Policy set always allows", ("-p",)),
    "always-denies": ("Policy set always denies", ("-p",)),
    "equivalent": ("Policy sets are equivalent", ("--policies1", "--policies2")),
    "implies": ("Policy set 1 implies policy set 2", ("--policies1", "--policies2")),
    "disjoint": ("Policy sets are disjoint", ("--policies1", "--policies2")),
}

_VERDICT_RE = re.compile(r"^(?P<mark>[✓✗]) (?P<claim>.+): (?P<verdict>VERIFIED|DOES NOT HOLD)$")
_UID_RE = re.compile(r'(?:[A-Za-z_][A-Za-z0-9_]*::)+"(?:[^"\\]|\\.)*"')
_CEX_REQUEST_RE = re.compile(
    rf"^principal: (?P<p>{_UID_RE.pattern}), action: (?P<a>{_UID_RE.pattern}), "
    rf"resource: (?P<r>{_UID_RE.pattern})$"
)
_CEX_ENTITY_RE = re.compile(
    rf"^  (?P<uid>{_UID_RE.pattern})(?: in \[(?P<parents>.*)\])?(?P<open> \{{)?(?P<comma>,)?$"
)
_EVAL_ERROR_RE = re.compile(r"^error while evaluating policy `.+`: .+$")
_NOTE_DETERMINING = "note: this decision was due to the following policies:"
_NOTE_NONE = "note: no policies applied to this request"
_ANNOTATION_RE = re.compile(r'^@(?P<key>[A-Za-z_][A-Za-z0-9_]*)\("(?P<val>(?:[^"\\]|\\.)*)"\)$')
_RESIDUAL_RE = re.compile(
    r"^(?P<effect>permit|forbid)\(principal, action, resource\) when \{ (?P<cond>.*) \};$"
)
_AUTHZ_CODES = {0: Decision.ALLOW, 2: Decision.DENY}
_TPE_CODES = {0: Decision.ALLOW, 2: Decision.DENY, 4: Decision.UNKNOWN}


# --------------------------------------------------------------------------- diagnostics


def parse_diagnostics(*streams: str) -> tuple[Diagnostic, ...]:
    """Diagnostics from `-f json` error output: one JSON object per line,
    or one pretty-printed object (dogwood). Non-JSON text becomes a plain
    diagnostic so nothing is silently dropped."""
    out: list[Diagnostic] = []
    for s in streams:
        text = s.strip()
        if not text:
            continue
        try:
            whole: Any = json.loads(text)
        except json.JSONDecodeError:
            whole = None
        obj = as_object(whole)
        if obj is not None:
            out.append(Diagnostic.from_json(obj))
            continue
        for raw in text.splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                d: Any = json.loads(line)
            except json.JSONDecodeError:
                d = None
            obj = as_object(d)
            if obj is not None:
                out.append(Diagnostic.from_json(obj))
            else:
                out.append(Diagnostic(message=line))
    return tuple(out)


def _error_proof(query: str, env: Env, c: Completed, why: str) -> ProofResult:
    diags = (Diagnostic(message=why), *parse_diagnostics(c.stderr, c.stdout if c.returncode else ""))
    return ProofResult(query=query, env=env, status=ProofStatus.ERROR, diagnostics=diags, seconds=c.seconds)


# --------------------------------------------------------------------------- symcc


def parse_symcc(query: str, env: Env, c: Completed) -> ProofResult:
    if query not in SYMCC_QUERIES:
        raise ValueError(f"unknown symcc query {query!r}")
    if c.timed_out:
        return ProofResult(
            query=query,
            env=env,
            status=ProofStatus.UNKNOWN,
            diagnostics=(Diagnostic(message="symcc timed out"),),
            seconds=c.seconds,
        )
    if c.returncode != 0:
        return _error_proof(query, env, c, f"symcc exited {c.returncode}")
    if c.stderr.strip():
        return _error_proof(query, env, c, "unexpected stderr output from symcc")
    lines = c.stdout.rstrip("\n").split("\n")
    m = _VERDICT_RE.match(lines[0])
    if not m:
        return _error_proof(query, env, c, f"unrecognised symcc output: {lines[0][:200]!r}")
    claim, verdict, mark = m.group("claim"), m.group("verdict"), m.group("mark")
    if claim != SYMCC_QUERIES[query][0]:
        return _error_proof(query, env, c, f"symcc claim {claim!r} does not match query {query!r}")
    if (mark == "✓") != (verdict == "VERIFIED"):
        return _error_proof(query, env, c, "symcc verdict mark and text disagree")
    rest = lines[1:]
    if verdict == "VERIFIED":
        if any(x.strip() for x in rest):
            return _error_proof(query, env, c, "unexpected output after VERIFIED")
        return ProofResult(query=query, env=env, status=ProofStatus.PROVED, seconds=c.seconds)
    cex = None
    if any(x.strip() for x in rest):
        try:
            cex = parse_counterexample(rest)
        except ValueError as e:
            return _error_proof(query, env, c, f"unrecognised counterexample: {e}")
    return ProofResult(
        query=query, env=env, status=ProofStatus.REFUTED, counterexample=cex, seconds=c.seconds
    )


def parse_counterexample(lines: list[str]) -> Counterexample:
    """Parse the block after DOES NOT HOLD (cedar 4.15.0 format)."""
    if not lines or lines[0].strip() != "Counterexample found:":
        raise ValueError("missing 'Counterexample found:' header")
    if len(lines) < 4:
        raise ValueError("truncated counterexample")
    m = _CEX_REQUEST_RE.match(lines[1])
    if not m:
        raise ValueError(f"bad request line {lines[1][:200]!r}")
    if not lines[2].startswith("context: "):
        raise ValueError("missing context line")
    i = 2
    ctx_lines = [lines[2].removeprefix("context: ")]
    i = 3
    while i < len(lines) and lines[i] != "entities: [":
        ctx_lines.append(lines[i])
        i += 1
    if i >= len(lines):
        raise ValueError("missing 'entities: [' line")
    i += 1
    entities: list[CexEntity] = []
    while i < len(lines) and lines[i] != "]":
        em = _CEX_ENTITY_RE.match(lines[i])
        if not em:
            raise ValueError(f"bad entity line {lines[i][:200]!r}")
        uid = em.group("uid")
        parents = tuple(sorted(_UID_RE.findall(em.group("parents") or "")))
        body: list[str] = []
        i += 1
        if em.group("open"):
            if em.group("comma"):
                raise ValueError(f"bad entity line {lines[i - 1][:200]!r}")
            while i < len(lines) and lines[i] != "  },":
                body.append(lines[i].strip())
                i += 1
            if i >= len(lines):
                raise ValueError(f"unterminated entity {uid}")
            i += 1
        elif not em.group("comma"):
            raise ValueError(f"bad entity line {lines[i - 1][:200]!r}")
        entities.append(CexEntity(uid=uid, parents=parents, body=tuple(body)))
    if i >= len(lines):
        raise ValueError("unterminated entities list")
    if any(x.strip() for x in lines[i + 1 :]):
        raise ValueError("unexpected output after counterexample")
    return Counterexample(
        principal=m.group("p"),
        action=m.group("a"),
        resource=m.group("r"),
        context="\n".join(ctx_lines),
        entities=tuple(sorted(entities, key=lambda e: e.uid)),
    )


# --------------------------------------------------------------------------- authorize


def parse_authorize(c: Completed) -> AuthorizeResult:
    def err(why: str) -> AuthorizeResult:
        diags = (Diagnostic(message=why), *parse_diagnostics(c.stderr))
        return AuthorizeResult(decision=Decision.ERROR, diagnostics=diags)

    if c.timed_out:
        return err("authorize timed out")
    expected = _AUTHZ_CODES.get(c.returncode)
    if expected is None:
        return err(f"authorize exited {c.returncode}")
    lines = [x for x in c.stdout.split("\n") if x.strip()]
    if not lines or lines[0] != expected.value.upper():
        return err(f"authorize output does not start with {expected.value.upper()}")
    eval_errors: list[str] = []
    policies: list[str] = []
    note: str | None = None
    for line in lines[1:]:
        if note is None and _EVAL_ERROR_RE.match(line):
            eval_errors.append(line)
        elif note is None and line in (_NOTE_DETERMINING, _NOTE_NONE):
            note = line
        elif note == _NOTE_DETERMINING and line.startswith("  ") and line.strip():
            policies.append(line.strip())
        else:
            return err(f"unrecognised authorize output line {line[:200]!r}")
    if note is None or (note == _NOTE_DETERMINING and not policies):
        return err("authorize output lacks the determining-policies note")
    return AuthorizeResult(
        decision=expected, determining_policies=tuple(policies), evaluation_errors=tuple(eval_errors)
    )


# --------------------------------------------------------------------------- tpe


def parse_tpe(c: Completed) -> TpeResult:
    def err(why: str) -> TpeResult:
        diags = (Diagnostic(message=why), *parse_diagnostics(c.stderr))
        return TpeResult(decision=Decision.ERROR, diagnostics=diags)

    if c.timed_out:
        return err("tpe timed out")
    expected = _TPE_CODES.get(c.returncode)
    if expected is None:
        return err(f"tpe exited {c.returncode}")
    lines = [x for x in c.stdout.split("\n") if x.strip()]
    if not lines or lines[0] != expected.value.upper():
        return err(f"tpe output does not start with {expected.value.upper()}")
    residuals: list[Residual] = []
    if len(lines) > 1:
        if lines[1] != "All policy residuals:":
            return err(f"unrecognised tpe output line {lines[1][:200]!r}")
        annotations: list[tuple[str, str]] = []
        for line in lines[2:]:
            am = _ANNOTATION_RE.match(line)
            if am:
                annotations.append((am.group("key"), am.group("val")))
                continue
            rm = _RESIDUAL_RE.match(line)
            if not rm:
                return err(f"unrecognised tpe residual line {line[:200]!r}")
            pid = next((v for k, v in annotations if k == "id"), "")
            residuals.append(
                Residual(
                    policy_id=pid,
                    effect=rm.group("effect"),
                    condition=rm.group("cond"),
                    annotations=tuple(annotations),
                )
            )
            annotations = []
        if annotations:
            return err("dangling annotation at end of tpe output")
    residuals.sort(key=lambda r: (r.policy_id, r.effect, r.condition))
    return TpeResult(decision=expected, residuals=tuple(residuals))


# --------------------------------------------------------------------------- run-tests (batch authorize)

Request = tuple[str, str, str]  # (principal uid, action uid, resource uid)
BATCH = 500  # requests per `run-tests` call; each carries its own copy of the entities

_TEST_LINE = re.compile(r"^  test (?P<name>\S+) \.\.\. (?P<rest>.*)$")
_RESULTS = re.compile(r"^results: (?P<passed>\d+) passed, (?P<failed>\d+) failed$")
_MISSING = "missing reason(s): "
_DENIED = "expected Allow, got Deny"
_ERRORS = "expected 0 error(s), but got "
_REASON = re.compile(r"`([^`]*)`(?:, |$)")


def parse_run_tests(c: Completed, names: Sequence[str], reasons: Sequence[str]) -> list[AuthorizeResult]:
    """`run-tests` output for tests that each expect Allow, every policy id as a
    reason, and no errors. A passing test is Allow with every reason; a failing
    one lists what differs. Anything else fails closed (ToolOutputError).

    The determining policies are known for Allow decisions only. Evaluation
    errors are visible only on Allow (reported as ERROR): on Deny, run-tests
    reports the decision mismatch alone. The decision is the same either way,
    since Cedar skips an erroring policy."""
    if c.timed_out:
        raise ToolOutputError("run-tests timed out")
    if c.returncode not in (0, 1) or c.stderr.strip():
        raise ToolOutputError(f"run-tests exited {c.returncode}", parse_diagnostics(c.stderr, c.stdout))
    lines = c.stdout.rstrip("\n").split("\n")
    if not lines or lines[0] != f"running {len(names)} test(s)":
        raise ToolOutputError(f"unrecognised run-tests header: {lines[0][:200]!r}")
    m = _RESULTS.match(lines[-1])
    if m is None:
        raise ToolOutputError(f"unrecognised run-tests summary: {lines[-1][:200]!r}")
    known, wanted = set(reasons), set(names)
    out: dict[str, AuthorizeResult] = {}
    passed = 0
    for line in lines[1:-1]:
        t = _TEST_LINE.match(line)
        if t is None or t["name"] not in wanted or t["name"] in out:
            raise ToolOutputError(f"unrecognised run-tests line: {line[:200]!r}")
        out[t["name"]] = _test_result(t["rest"], reasons, known)
        passed += t["rest"] == "ok"
    if len(out) != len(names):
        raise ToolOutputError(f"run-tests reported {len(out)} of {len(names)} tests")
    if (int(m["passed"]), int(m["failed"])) != (passed, len(names) - passed) or (c.returncode == 0) != (
        passed == len(names)
    ):
        raise ToolOutputError("run-tests summary or exit code disagrees with the test lines")
    return [out[n] for n in names]


def _test_result(rest: str, reasons: Sequence[str], known: set[str]) -> AuthorizeResult:
    if rest == "ok":
        return AuthorizeResult(Decision.ALLOW, tuple(reasons))
    if not rest.startswith("fail: "):
        raise ToolOutputError(f"unrecognised run-tests result: {rest[:200]!r}")
    body = rest.removeprefix("fail: ")
    decision, missing = Decision.ALLOW, set[str]()
    while body:
        if body.startswith(_ERRORS):  # the error text runs to the end of the line
            return AuthorizeResult(Decision.ERROR, (), (body,))
        clause, _, body = body.partition("; ")
        if clause == _DENIED:
            decision = Decision.DENY
        elif clause.startswith(_MISSING):
            items = clause.removeprefix(_MISSING)
            ids = _REASON.findall(items)
            if "".join(f"`{i}`, " for i in ids).removesuffix(", ") != items or not set(ids) <= known:
                raise ToolOutputError(f"unrecognised run-tests reasons: {items[:200]!r}")
            missing |= set(ids)
        else:
            raise ToolOutputError(f"unrecognised run-tests clause: {clause[:200]!r}")
    if decision is Decision.DENY:
        return AuthorizeResult(Decision.DENY)
    return AuthorizeResult(Decision.ALLOW, tuple(r for r in reasons if r not in missing))


# --------------------------------------------------------------------------- validate / translate


def parse_validate(c: Completed) -> ValidateResult:
    if c.timed_out:
        raise ToolOutputError("validate timed out")
    diags = parse_diagnostics(c.stdout, c.stderr)
    if c.returncode == 0:
        if not any(d.message == "policy set validation passed" for d in diags):
            raise ToolOutputError("validate exited 0 without 'policy set validation passed'", diags)
        return ValidateResult(valid=True, diagnostics=diags)
    if c.returncode == 3 and any(d.severity == "error" for d in diags):
        return ValidateResult(valid=False, diagnostics=diags)
    raise ToolOutputError(f"validate exited {c.returncode}", diags)


def parse_json_output(c: Completed, what: str) -> dict[str, Any]:
    if c.timed_out:
        raise ToolOutputError(f"{what} timed out")
    if c.returncode != 0:
        diags = parse_diagnostics(c.stderr, c.stdout)
        cls = InputRejectedError if diags else ToolOutputError
        raise cls(f"{what} exited {c.returncode}: " + "; ".join(diags[0].flatten() if diags else []), diags)
    try:
        d: Any = json.loads(c.stdout)
    except json.JSONDecodeError as e:
        raise ToolOutputError(f"{what} printed invalid JSON: {e}") from e
    obj = as_object(d)
    if obj is None:
        raise ToolOutputError(f"{what} printed JSON that is not an object")
    return obj


# --------------------------------------------------------------------------- CLI wrapper


class CedarCli:
    """Typed wrapper over the pinned `cedar` binary. Construct through
    `authztools.toolchain.Toolchain`, which has checked the versions."""

    def __init__(self, cedar: Path, cvc5: Path, runner: Runner, timeout: float) -> None:
        self._cedar = str(cedar)
        self._cvc5 = str(cvc5)
        self._run = runner
        self._timeout = timeout

    def _call(self, *args: str) -> Completed:
        return self._run([self._cedar, *args], timeout=self._timeout)

    # -- SymCC

    def symcc(
        self, query: str, env: Env, schema: Path, *files: Path, counterexample: bool = True
    ) -> ProofResult:
        """One SymCC query over one request environment.

        `files` are the policy files in the order the query takes them
        (one for single-policy/set queries, two for comparisons).
        """
        if query not in SYMCC_QUERIES:
            raise ValueError(f"unknown symcc query {query!r}")
        flags = SYMCC_QUERIES[query][1]
        if len(files) != len(flags):
            raise ValueError(f"symcc {query} takes {len(flags)} policy file(s), got {len(files)}")
        p, a, r = env
        args = [
            "symcc",
            "--cvc5-path",
            self._cvc5,
            "--principal-type",
            p,
            "--action",
            a,
            "--resource-type",
            r,
            "-s",
            str(schema),
            *_schema_format(schema),
            "--counterexample" if counterexample else "--no-counterexample",
            query,
            "-f",
            "json",
        ]
        for flag, f in zip(flags, files, strict=True):
            args += [flag, str(f)]
            if f.suffix == ".json":  # Cedar's JSON policy format
                args += ["--policy-format" if flag == "-p" else f"{flag}-format", "json"]
        return parse_symcc(query, env, self._call(*args))

    def implies(self, env: Env, schema: Path, policies1: Path, policies2: Path) -> ProofResult:
        return self.symcc("implies", env, schema, policies1, policies2)

    def equivalent(self, env: Env, schema: Path, policies1: Path, policies2: Path) -> ProofResult:
        return self.symcc("equivalent", env, schema, policies1, policies2)

    def always_denies(self, env: Env, schema: Path, policies: Path) -> ProofResult:
        return self.symcc("always-denies", env, schema, policies)

    def never_errors(self, env: Env, schema: Path, policy: Path) -> ProofResult:
        return self.symcc("never-errors", env, schema, policy)

    # -- evaluation

    def authorize(
        self,
        policies: Path,
        entities: Path,
        principal: str,
        action: str,
        resource: str,
        context: Mapping[str, Any] | None = None,
        schema: Path | None = None,
    ) -> AuthorizeResult:
        with _context_file(context) as ctx:
            args = [
                "authorize",
                "-p",
                str(policies),
                "--entities",
                str(entities),
                "--principal",
                principal,
                "--action",
                action,
                "--resource",
                resource,
                "-c",
                ctx,
                "-v",
                "-f",
                "json",
            ]
            if schema is not None:
                args += ["-s", str(schema), *_schema_format(schema)]
            return parse_authorize(self._call(*args))

    def authorize_batch(
        self, policies: Path, entities: Path, requests: Sequence[Request]
    ) -> list[AuthorizeResult]:
        """Many `authorize` requests (empty context) through `cedar run-tests`,
        one process per BATCH. Determining policies are reported for Allow only."""
        reasons = list(self.translate_policy(policies)["staticPolicies"])
        bad = [r for r in reasons if "`" in r or ", " in r or "; " in r]
        if bad:
            raise ToolOutputError(f"policy ids {bad} cannot be read back from run-tests output")
        ents: Any = json.loads(entities.read_text())
        out: list[AuthorizeResult] = []
        for start in range(0, len(requests), BATCH):
            chunk = requests[start : start + BATCH]
            names = [f"r{start + i}" for i in range(len(chunk))]
            tests: list[dict[str, Any]] = [
                {
                    "name": n,
                    "request": {"principal": p, "action": a, "resource": r, "context": {}},
                    "entities": ents,
                    "decision": "allow",
                    "reason": reasons,
                    "num_errors": 0,
                }
                for n, (p, a, r) in zip(names, chunk, strict=True)
            ]
            with tempfile.TemporaryDirectory(prefix="authztools-") as d:
                f = Path(d) / "tests.json"
                f.write_text(json.dumps(tests))
                c = self._call("run-tests", "-p", str(policies), "--tests", str(f), "-f", "json")
            out += parse_run_tests(c, names, reasons)
        return out

    def tpe(
        self,
        schema: Path,
        policies: Path,
        entities: Path,
        principal_type: str,
        action: str,
        resource_type: str,
        *,
        principal_eid: str | None = None,
        resource_eid: str | None = None,
        context: Mapping[str, Any] | None = None,
        policy_format: str = "cedar",
    ) -> TpeResult:
        """`policy_format`: `cedar` text, or `json` (Cedar's JSON policy set format)."""
        if policy_format not in ("cedar", "json"):
            raise ValueError(f"policy_format must be cedar or json, not {policy_format!r}")
        with _context_file(context) as ctx:
            args = [
                "tpe",
                "-s",
                str(schema),
                *_schema_format(schema),
                "-p",
                str(policies),
                "--policy-format",
                policy_format,
                "--entities",
                str(entities),
                "--principal-type",
                principal_type,
                "-a",
                action,
                "--resource-type",
                resource_type,
                "-c",
                ctx,
                "-f",
                "json",
            ]
            if principal_eid is not None:
                args += ["--principal-eid", principal_eid]
            if resource_eid is not None:
                args += ["--resource-eid", resource_eid]
            return parse_tpe(self._call(*args))

    # -- static

    def validate(self, schema: Path, policies: Path, *, strict: bool = True) -> ValidateResult:
        args = ["validate", "-s", str(schema), *_schema_format(schema), "-p", str(policies), "-f", "json"]
        if strict:
            args += ["--validation-mode", "strict"]
        return parse_validate(self._call(*args))

    def translate_policy(self, policies: Path) -> dict[str, Any]:
        """Cedar's JSON policy AST (input to the IR front end)."""
        d = parse_json_output(
            self._call("translate-policy", "--direction", "cedar-to-json", "-p", str(policies), "-f", "json"),
            "translate-policy",
        )
        if not isinstance(d.get("staticPolicies"), dict):
            raise ToolOutputError("translate-policy JSON lacks staticPolicies")
        return d

    def translate_schema(self, schema: Path) -> dict[str, Any]:
        return parse_json_output(
            self._call("translate-schema", "--direction", "cedar-to-json", "-s", str(schema), "-f", "json"),
            "translate-schema",
        )


def _schema_format(schema: Path) -> list[str]:
    """A `.json` schema is Cedar's JSON schema format; anything else is Cedar syntax."""
    return ["--schema-format", "json"] if schema.suffix == ".json" else []


@contextmanager
def _context_file(context: Mapping[str, Any] | None) -> Generator[str]:
    """Write a context record to a temp file for the duration of a call."""
    with tempfile.TemporaryDirectory(prefix="authztools-") as d:
        p = Path(d) / "context.json"
        p.write_text(json.dumps(dict(context or {})))
        yield str(p)

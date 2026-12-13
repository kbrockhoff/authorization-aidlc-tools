"""Rule hygiene with SymCC (G3; ported from the Cedar spike).

Per rule, over every request environment of the schema:

- **dead**: the rule never matches in any environment;
- **may error**: in an environment where it can match, evaluating it can
  raise an error (an erroring forbid is skipped, so it fails open);
- **redundant**: removing it leaves the policy set equivalent in every
  environment where it can match (e.g. a forbid on actions nothing permits).

A query that is neither proved nor refuted makes the rule's result
`error`, so hygiene never reports a clean bill on an unknown.
"""

from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from authztools.toolchain import ProofStatus, Toolchain
from authztools.verify.invariants import SchemaEnvs

Env = tuple[str, str, str]


@dataclass
class RuleHygiene:
    rule: str
    effect: str
    dead: bool = False
    redundant: bool = False
    may_error: list[Env] = field(default_factory=list[Env])
    errors: list[str] = field(default_factory=list[str])  # queries that were neither proved nor refuted

    @property
    def flags(self) -> list[str]:
        out = [n for n in ("dead", "redundant") if getattr(self, n)]
        if self.may_error:
            out.append("may_error")
        if self.errors:
            out.append("error")
        return out


def _policy_file(path: Path, policies: dict[str, Any]) -> Path:
    path.write_text(json.dumps({"staticPolicies": policies, "templates": {}, "templateLinks": []}))
    return path


def hygiene(tc: Toolchain, schema: Path, policies: Path) -> list[RuleHygiene]:
    est = tc.cedar.translate_policy(policies)
    static = cast("dict[str, Any]", est["staticPolicies"])
    envs = SchemaEnvs.of(tc.cedar.translate_schema(schema)).envs
    out: list[RuleHygiene] = []
    with tempfile.TemporaryDirectory(prefix="authztools-hygiene-") as d:
        for pid, p in static.items():
            name = str(cast("dict[str, Any]", p.get("annotations", {})).get("id", pid))
            h = RuleHygiene(name, str(p["effect"]))
            one = _policy_file(Path(d) / f"{pid}.json", {pid: p})
            rest = _policy_file(Path(d) / f"rest_{pid}.json", {k: v for k, v in static.items() if k != pid})
            matches, needed = False, False
            for env in envs:
                nm = tc.cedar.symcc("never-matches", env, schema, one, counterexample=False)
                if nm.status is ProofStatus.PROVED:
                    continue
                if nm.status is not ProofStatus.REFUTED:
                    h.errors.append(f"never-matches {env}: {nm.status.value}")
                    continue
                matches = True
                ne = tc.cedar.symcc("never-errors", env, schema, one, counterexample=False)
                if ne.status is ProofStatus.REFUTED:
                    h.may_error.append(env)
                elif ne.status is not ProofStatus.PROVED:
                    h.errors.append(f"never-errors {env}: {ne.status.value}")
                eq = tc.cedar.symcc("equivalent", env, schema, policies, rest, counterexample=False)
                if eq.status is ProofStatus.REFUTED:
                    needed = True
                elif eq.status is not ProofStatus.PROVED:
                    h.errors.append(f"equivalent {env}: {eq.status.value}")
                    needed = True  # unknown: never claim redundancy
            h.dead = not matches and not h.errors
            h.redundant = matches and not needed
            out.append(h)
    return out

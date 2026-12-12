"""Lint for Cedar + Dogwood (.dw) policies: the restricted temporal profile
(authztools-3z7). See `rules.py` for the rule table."""

from __future__ import annotations

from pathlib import Path

from authztools.lint.dogwood.rules import Finding, lint_source
from authztools.lint.dogwood.source import SourceError, parse_source
from authztools.toolchain import Toolchain


def lint_file(tc: Toolchain, path: Path) -> list[Finding]:
    """Dogwood checks validity first; then the profile rules run on the parsed blocks."""
    parsed = tc.dogwood.check_parse(path)
    if not parsed.ok:
        msg = "; ".join(m for d in parsed.diagnostics for m in d.flatten()) or "rejected"
        return [Finding("DW-PARSE", "error", None, 1, 1, f"Dogwood rejects this file: {msg}")]
    text = path.read_text()
    try:
        src = parse_source(text)
    except SourceError as e:
        line = text.count("\n", 0, e.offset) + 1
        return [
            Finding(
                "DW-PARSE",
                "error",
                None,
                line,
                1,
                f"authztools cannot read this file although Dogwood accepts it: {e}",
            )
        ]
    findings = lint_source(src)
    if len(src.policies) != parsed.policy_count:
        msg = f"authztools found {len(src.policies)} policies, Dogwood {parsed.policy_count}"
        findings.append(Finding("DW-PARSE", "error", None, 1, 1, msg))
    return findings


__all__ = ["Finding", "lint_file"]

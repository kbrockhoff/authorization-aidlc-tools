"""Lint for Cedar source policies (authztools-b3w). See `rules.py` for the
rule table. Runs on Cedar's own JSON AST, so there is no second parser to
trust; the source text is scanned only to locate findings."""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, cast

from authztools.lint.cedar.locate import first_line_containing, policy_spans
from authztools.lint.cedar.rules import (
    Finding,
    LintConfig,
    SchemaView,
    SessionTags,
    lint_entities,
    lint_policies,
)
from authztools.toolchain import Toolchain
from authztools.toolchain.errors import InputRejectedError


@dataclass(frozen=True)
class Located:
    finding: Finding
    path: Path
    line: int | None = None
    end_line: int | None = None


def _schema_json(tc: Toolchain, schema: Path) -> dict[str, Any]:
    if schema.suffix == ".json":
        return cast("dict[str, Any]", json.loads(schema.read_text()))
    return tc.cedar.translate_schema(schema)


def lint(
    tc: Toolchain, schema: Path, policies: Path, entities: Path | None = None, cfg: LintConfig | None = None
) -> list[Located]:
    cfg = cfg or LintConfig()
    out: list[Located] = []
    try:  # parse first: validate does not classify a parse error (exit 1)
        est = tc.cedar.translate_policy(policies)
    except InputRejectedError as e:
        out.append(Located(Finding("L0", "error", None, f"cedar cannot parse the policies: {e}"), policies))
        return out
    v = tc.cedar.validate(schema, policies, strict=True)
    if not v.valid:
        msg = "; ".join(m for d in v.diagnostics for m in d.flatten()) or "rejected"
        out.append(Located(Finding("L0", "error", None, f"strict validation fails: {msg}"), policies))
    sj = _schema_json(tc, schema)
    view = SchemaView.from_json(sj)
    if cfg.session is not None and cfg.session.lakehouse is not None:
        from authztools.translate.lakehouse.config import encoding_problems  # noqa: PLC0415

        cfg = replace(
            cfg, session=replace(cfg.session, unencodable=encoding_problems(cfg.session.lakehouse, sj))
        )
    spans = {s.key: s for s in policy_spans(policies.read_text())}
    for f in lint_policies(est, view, cfg):
        if f.file == "schema":
            out.append(Located(f, schema))
            continue
        span = spans.get(f.key) if f.key else None
        out.append(Located(f, policies, span.start_line, span.end_line) if span else Located(f, policies))
    if entities is not None:
        etext = entities.read_text()
        data = cast("list[dict[str, Any]]", json.loads(etext))
        for f in lint_entities(data, view, cfg):
            line = first_line_containing(etext, json.dumps(f.key)) if f.key else None
            out.append(Located(f, entities, line))
    return out


def session_tags(lakeformation_config: str) -> SessionTags | None:
    """L8 input from a Lake Formation or lakehouse target config (None: no users
    in a role). A lakehouse config (it names a `tenant`) also enables L9."""
    import yaml  # noqa: PLC0415

    from authztools.translate.lakeformation.config import session_declaration  # noqa: PLC0415

    d = session_declaration(lakeformation_config)
    if d is None:
        return None
    raw = yaml.safe_load(lakeformation_config)
    if not (isinstance(raw, dict) and "tenant" in raw):
        return SessionTags(principal_type=d[0], resource_types=d[1], sources=d[2])
    labels = cast("dict[str, Any]", cast("dict[str, Any]", raw).get("labels") or {})
    isolation = {
        lb: str(cast("dict[str, Any]", labels[lb]).get("attribute", lb))
        for lb in ("tenant", "zone")
        if isinstance(labels.get(lb), dict)
    }
    return SessionTags(
        principal_type=d[0],
        resource_types=d[1],
        sources=d[2],
        lakehouse=lakeformation_config,
        isolation=isolation,
    )


__all__ = ["Finding", "LintConfig", "Located", "SessionTags", "lint", "session_tags"]

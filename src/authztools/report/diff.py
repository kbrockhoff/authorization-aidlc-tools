"""Access diff between two audit report bundles (intent G6; authztools-1bp.4).

Reviewers approve a policy change from "who gains or loses which actions on
which resources". This compares two bundles written by `authztools report`
(typically the pull request's base and head) and lists:

- **access**: (principal, action, resource) grants from `effective_access`
  that were gained or lost, and grants whose enforcing targets changed;
- **properties** whose result or assurance changed;
- **targets** whose plan files or untranslatable rules changed.

It only compares; it decides nothing, so it exits 0 whatever changed. It
refuses (DiffError) when either bundle has no computed effective access:
an empty diff would then claim "no access change" without evidence.
"""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any, cast

import jsonschema

SCHEMA_ID = "https://github.com/kbrockhoff/authorization-aidlc-tools/access-diff/v1"
NOT_COMPUTED = "not computed"

Key = tuple[str, str, str]  # principal, action, resource


class DiffError(ValueError):
    """A bundle cannot be compared."""


def load_schema() -> dict[str, Any]:
    text = resources.files("authztools.report").joinpath("access-diff.schema.json").read_text()
    return cast("dict[str, Any]", json.loads(text))


def load_report(bundle: Path) -> dict[str, Any]:
    """`report.json` of a bundle directory (or the file itself)."""
    path = bundle / "report.json" if bundle.is_dir() else bundle
    if not path.is_file():
        raise DiffError(f"{path}: no report.json")
    try:
        r: Any = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        raise DiffError(f"{path}: not JSON: {e}") from e
    if not isinstance(r, dict) or "effective_access" not in r:
        raise DiffError(f"{path}: not an audit report")
    raw: object = cast("dict[str, Any]", r)["effective_access"]
    if not isinstance(raw, dict):
        raise DiffError(f"{path}: effective_access is not an object")
    ea = cast("dict[str, Any]", raw)
    basis, principals = ea.get("basis"), ea.get("principals")
    if not isinstance(basis, str) or not basis.strip() or basis.startswith(NOT_COMPUTED):
        raise DiffError(f"{path}: effective access was not computed (no basis)")
    if not isinstance(principals, list):
        raise DiffError(f"{path}: effective_access.principals is not a list")
    return cast("dict[str, Any]", r)


def _obj(v: object) -> dict[str, Any]:
    return cast("dict[str, Any]", v) if isinstance(v, dict) else {}


def _grants(report: dict[str, Any]) -> dict[Key, dict[str, Any]]:
    out: dict[Key, dict[str, Any]] = {}
    for p in cast("list[dict[str, Any]]", report["effective_access"].get("principals", [])):
        for g in cast("list[dict[str, Any]]", p.get("grants", [])):
            for a in cast("list[dict[str, Any]]", g.get("actions", [])):
                out[(str(p["principal"]), str(a["action"]), str(g["resource"]))] = {
                    "resource_type": str(g.get("resource_type", "")),
                    "by": sorted(str(x) for x in a.get("by", [])),
                    # per action when the report has it (authztools-1bp.26), else the row's
                    "enforced_on": sorted(str(x) for x in a.get("enforced_on", g.get("enforced_on", []))),
                }
    return out


def _row(k: Key, v: dict[str, Any]) -> dict[str, Any]:
    return {"principal": k[0], "action": k[1], "resource": k[2], **v}


def _properties(base: dict[str, Any], head: dict[str, Any]) -> list[dict[str, Any]]:
    def index(r: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {
            str(p["id"]): {"result": p.get("result"), "assurance": _obj(p.get("assurance")).get("level")}
            for p in cast("list[dict[str, Any]]", r.get("properties", []))
        }

    b, h = index(base), index(head)
    return [
        {"id": i, "base": b.get(i), "head": h.get(i)}
        for i in sorted(b.keys() | h.keys())
        if b.get(i) != h.get(i)
    ]


def _targets(base: dict[str, Any], head: dict[str, Any]) -> list[dict[str, Any]]:
    def digests(r: dict[str, Any]) -> dict[str, str]:
        return {
            str(i["path"]): str(i.get("sha256"))
            for i in cast("list[dict[str, Any]]", r.get("inputs", []))
            if i.get("role") == "target-plan"
        }

    def index(r: dict[str, Any]) -> dict[str, dict[str, Any]]:
        d = digests(r)
        return {
            str(t["id"]): {
                "kind": str(t.get("kind")),
                "plan": {str(p): d.get(str(p), "") for p in cast("list[str]", t.get("plan", []))},
                "untranslatable": sorted(
                    str(u["rule"]) for u in cast("list[dict[str, Any]]", t.get("untranslatable", []))
                ),
            }
            for t in cast("list[dict[str, Any]]", r.get("targets", []))
        }

    b, h = index(base), index(head)
    out: list[dict[str, Any]] = []
    for tid in sorted(b.keys() | h.keys()):
        bt, ht = b.get(tid), h.get(tid)
        bp: dict[str, str] = bt["plan"] if bt else {}
        hp: dict[str, str] = ht["plan"] if ht else {}
        bu: set[str] = set(bt["untranslatable"]) if bt else set()
        hu: set[str] = set(ht["untranslatable"]) if ht else set()
        row: dict[str, Any] = {
            "id": tid,
            "kind": (ht or bt or {}).get("kind", ""),
            "status": "added" if bt is None else "removed" if ht is None else "changed",
            "plan": {
                "added": sorted(hp.keys() - bp.keys()),
                "removed": sorted(bp.keys() - hp.keys()),
                "changed": sorted(p for p in bp.keys() & hp.keys() if bp[p] != hp[p]),
            },
            "untranslatable": {"added": sorted(hu - bu), "removed": sorted(bu - hu)},
        }
        if bt is None or ht is None or any(row["plan"].values()) or any(row["untranslatable"].values()):
            out.append(row)
    return out


def _snapshots(r: dict[str, Any]) -> list[str]:
    """Digests of the entity snapshots the effective access was computed from."""
    return sorted(
        str(i.get("sha256"))
        for i in cast("list[dict[str, Any]]", r.get("inputs", []))
        if i.get("role") == "entity-snapshot"
    )


def _same_snapshot(base: dict[str, Any], head: dict[str, Any], bb: str, hb: str) -> bool:
    b, h = _snapshots(base), _snapshots(head)
    return b == h if b and h else bb == hb


def diff(base: dict[str, Any], head: dict[str, Any]) -> dict[str, Any]:
    bg, hg = _grants(base), _grants(head)
    gained = [_row(k, hg[k]) for k in sorted(hg.keys() - bg.keys())]
    lost = [_row(k, bg[k]) for k in sorted(bg.keys() - hg.keys())]
    moved = [
        {"principal": k[0], "action": k[1], "resource": k[2],
         "base": bg[k]["enforced_on"], "head": hg[k]["enforced_on"]}
        for k in sorted(bg.keys() & hg.keys())
        if bg[k]["enforced_on"] != hg[k]["enforced_on"]
    ]  # fmt: skip
    bb, hb = str(base["effective_access"].get("basis")), str(head["effective_access"].get("basis"))
    d: dict[str, Any] = {
        "$schema": SCHEMA_ID,
        "base": {"report_id": base.get("report_id"), "verdict": _obj(base.get("verdict")).get("status")},
        "head": {"report_id": head.get("report_id"), "verdict": _obj(head.get("verdict")).get("status")},
        # same snapshot = same entity-snapshot contents. The basis text names checkout paths
        # (a base worktree differs), so it decides only when a report records no digest.
        "basis": {"base": bb, "head": hb, "same": _same_snapshot(base, head, bb, hb)},
        "access": {"gained": gained, "lost": lost, "enforcement_changed": moved},
        "properties": _properties(base, head),
        "targets": _targets(base, head),
    }
    jsonschema.Draft202012Validator(load_schema()).validate(d)  # pyright: ignore[reportUnknownMemberType]
    return d


def changed(d: dict[str, Any]) -> bool:
    a = d["access"]
    return bool(a["gained"] or a["lost"] or a["enforcement_changed"] or d["properties"] or d["targets"])


# --------------------------------------------------------------------------- Markdown


def _c(s: object) -> str:
    return "`" + str(s).replace("`", "'").replace("|", "\\|") + "`"


def _list(xs: list[str]) -> str:
    return ", ".join(_c(x) for x in xs) or "none"


def _table(head: list[str], rows: list[list[str]], max_rows: int) -> list[str]:
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join(r) + " |" for r in rows[:max_rows]]
    if len(rows) > max_rows:
        out.append(f"\n…and {len(rows) - max_rows} more (see the JSON diff).")
    return out


def render_markdown(d: dict[str, Any], max_rows: int = 200) -> str:
    a = d["access"]
    lines = ["## Access diff", ""]
    verdicts = f"verdict {d['base']['verdict']} → {d['head']['verdict']}"
    snapshot_note = ["", "> The two snapshots differ, so some changes may come from data, not policy."]
    if not changed(d):
        note = [] if d["basis"]["same"] else snapshot_note
        return "\n".join(
            [*lines, f"No change in access, properties or target plans ({verdicts}).", *note, ""]
        )
    lines.append(
        f"**{len(a['gained'])} gained**, **{len(a['lost'])} lost**, "
        f"{len(a['enforcement_changed'])} with changed enforcement; {verdicts}."
    )
    if not d["basis"]["same"]:
        lines += snapshot_note
    for title, grants in (("Gained", a["gained"]), ("Lost", a["lost"])):
        if grants:
            lines += ["", f"### {title}", ""]
            lines += _table(
                ["Principal", "Action", "Resource", "Granted by", "Enforced on"],
                [[_c(r["principal"]), _c(r["action"]), _c(r["resource"]), _list(r["by"]),
                  _list(r["enforced_on"])] for r in grants],
                max_rows,
            )  # fmt: skip
    if a["enforcement_changed"]:
        lines += ["", "### Enforcement changed", ""]
        lines += _table(
            ["Principal", "Action", "Resource", "Before", "After"],
            [[_c(r["principal"]), _c(r["action"]), _c(r["resource"]), _list(r["base"]), _list(r["head"])]
             for r in a["enforcement_changed"]],
            max_rows,
        )  # fmt: skip
    if d["properties"]:

        def res(x: dict[str, Any] | None) -> str:
            return "absent" if x is None else f"{x['result']} ({x['assurance']})"

        lines += ["", "### Properties", ""]
        lines += _table(
            ["Property", "Before", "After"],
            [[_c(p["id"]), res(p["base"]), res(p["head"])] for p in d["properties"]],
            max_rows,
        )
    if d["targets"]:
        lines += ["", "### Targets", ""]
        rows: list[list[str]] = []
        for t in d["targets"]:
            p, u = t["plan"], t["untranslatable"]
            rows.append([
                f"{_c(t['id'])} ({t['kind']}, {t['status']})",
                f"{len(p['added'])} added, {len(p['removed'])} removed, {len(p['changed'])} changed",
                _list(u["added"]),
                _list(u["removed"]),
            ])  # fmt: skip
        lines += _table(
            ["Target", "Plan files", "Newly untranslatable", "No longer untranslatable"], rows, max_rows
        )
    return "\n".join([*lines, ""])

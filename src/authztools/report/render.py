"""Renderings of a report: Markdown (always), HTML (same content, styled) and
SARIF 2.1.0 (findings only). The JSON report is canonical; these are views."""

from __future__ import annotations

import html
from typing import Any

from authztools import __version__

Table = tuple[list[str], list[list[str]]]


def _sections(r: dict[str, Any]) -> list[tuple[str, list[str | Table]]]:
    """Report content as (heading, blocks); a block is a paragraph or a table."""
    v = r["verdict"]
    out: list[tuple[str, list[str | Table]]] = []
    head: list[str | Table] = [
        f"Verdict: {v['status'].upper()}",
        f"Report {r['report_id']} · run {r['run']['started_at']} · profile "
        f"{r['run'].get('profile', '')} · schema {r['schema_version']}",
    ]
    if v["reasons"]:
        head.append(
            (["Reason", "Item", "Detail"], [[x["code"], x["ref"], x.get("detail", "")] for x in v["reasons"]])
        )
    out.append(("Verdict", head))

    rows: list[list[str]] = []
    for p in r["properties"]:
        a = p["assurance"]["level"]
        if "domain" in p["assurance"]:
            a += f", n={p['assurance']['domain']['size']}"
        rows.append(
            [
                p["id"],
                p["title"],
                p["result"],
                a,
                p["required_assurance"],
                "yes" if p["meets_requirement"] else "no",
            ]
        )
    blocks: list[str | Table] = [(["ID", "Property", "Result", "Assurance", "Required", "Met"], rows)]
    for p in r["properties"]:
        if p.get("shortfall_reason"):
            blocks.append(f"{p['id']} is below its required assurance: {p['shortfall_reason']}")
        for c in p.get("counterexamples", []):
            req = c["request"]
            blocks.append(
                f"{p['id']} counterexample {c['id']} ({c['kind']}): {req['principal']} {req['action']} "
                f"{req['resource']}; expected {c.get('expected')}, actual {c.get('actual')}; "
                f"replay: {c['reproduce']}"
            )
    out.append(("Properties", blocks))

    tblocks: list[str | Table] = []
    for t in r["targets"]:
        sp = next((p for p in r["properties"] if p["id"] == t["soundness"]), None)
        tblocks.append(
            f"{t['id']} ({t['kind']}): soundness {t['soundness']} "
            f"{sp['result'] if sp else 'missing'}; plan {', '.join(t['plan'])}; drift {t['drift']['status']}"
        )
        if t["untranslatable"]:
            tblocks.append(
                (
                    ["Rule", "Reasons", "Handling", "Acknowledged", "Detail"],
                    [
                        [
                            u["rule"],
                            ", ".join(u["reasons"]),
                            u["handling"],
                            "yes" if u.get("acknowledged") else "no",
                            u.get("detail", ""),
                        ]
                        for u in t["untranslatable"]
                    ],
                )
            )
    out.append(("Targets", tblocks or ["No targets in this run."]))

    out.append(
        (
            "Assumptions and trust base",
            [
                (
                    ["ID", "Category", "Assumption", "Validation"],
                    [
                        [a["id"], a["category"], a["statement"], a["validation"]["status"]]
                        for a in r["assumptions"]
                    ],
                )
            ],
        )
    )

    tids = [t["id"] for t in r["targets"]]
    trows: list[list[str]] = []
    for s in r["traceability"]["source_rules"]:
        loc = s["location"]
        lines = f"{loc.get('start_line', '')}-{loc.get('end_line', '')}" if "start_line" in loc else ""
        cells: list[str] = []
        for t in tids:
            ls = [x for x in r["traceability"]["links"] if x["rule"] == s["id"] and x["target"] == t]
            cells.append("; ".join(x["relation"] for x in ls) or "")
        trows.append([f"{s['id']} ({s['effect']})", lines, *cells])
    out.append(("Traceability", [(["Source rule", "Lines", *tids], trows)]))

    eblocks: list[str | Table] = [r["effective_access"]["basis"] + "."]
    erows: list[list[str]] = []
    for p in r["effective_access"]["principals"]:
        for g in p["grants"]:
            row_on = list(g.get("enforced_on", []))
            mixed = any(list(a.get("enforced_on", row_on)) != row_on for a in g["actions"])

            acts = ", ".join(_action_cell(a, mixed) for a in g["actions"])
            erows.append([p["principal"], g["resource"], acts, ", ".join(g.get("enforced_on", [])) or "none"])
    eblocks.append((["Principal", "Resource", "Actions", "Enforced on"], erows))
    out.append(("Effective access", eblocks))

    out.append(
        (
            "Findings",
            [
                (
                    ["ID", "Level", "Rule", "Message", "Location"],
                    [
                        [
                            f["id"],
                            f["level"],
                            f["rule_id"],
                            f["message"],
                            f"{f['location']['path']}:{f['location'].get('start_line', '')}"
                            if "location" in f
                            else "",
                        ]
                        for f in r["findings"]
                    ],
                )
            ],
        )
    )

    if "compliance" in r:
        c = r["compliance"]
        out.append(
            (
                "Compliance",
                [
                    f"Mapping {c['mapping']} (evidence only; the tool never claims a control is met).",
                    (
                        ["Framework", "Control", "Evidence", "Status"],
                        [
                            [x["framework"], x["control"], ", ".join(x["evidence"]), x["evidence_status"]]
                            for x in c["controls"]
                        ],
                    ),
                ],
            )
        )

    out.append(
        (
            "What was verified",
            [
                (
                    ["Input", "Role", "SHA-256"],
                    [[i["path"], i["role"], i["sha256"][:16] + "…"] for i in r["inputs"]],
                ),
                (["Tool", "Version", "Role"], [[t["name"], t["version"], t["role"]] for t in r["toolchain"]]),
                "Proof artifacts kept: "
                + (", ".join(a["path"] for a in r["proof_artifacts"]) or "none")
                + ". No solver proof certificates (SymCC emits none).",
            ],
        )
    )
    return out


def _md_cell(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def markdown(r: dict[str, Any]) -> str:
    lines = ["# Authorization verification audit report", ""]
    for n, (title, blocks) in enumerate(_sections(r)):
        if n:
            lines += [f"## {title}", ""]
        for b in blocks:
            if isinstance(b, str):
                lines += [f"**{b}**" if b.startswith("Verdict:") else b, ""]
            else:
                head, rows = b
                lines.append("| " + " | ".join(head) + " |")
                lines.append("|" + "---|" * len(head))
                lines += ["| " + " | ".join(_md_cell(c) for c in row) + " |" for row in rows]
                lines.append("")
    return "\n".join(lines)


_CSS = """body{font-family:system-ui,sans-serif;margin:2rem;max-width:80rem;color:#1f2328}
table{border-collapse:collapse;margin:0 0 1rem}
th,td{border:1px solid #d0d7de;padding:.3rem .6rem;text-align:left;vertical-align:top}
th{background:#f6f8fa}.pass{color:#1a7f37}.fail{color:#cf222e}code{font-size:.9em}"""


def html_report(r: dict[str, Any]) -> str:
    e = html.escape
    out = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>Authorization verification audit report</title>",
        f"<style>{_CSS}</style></head><body>",
        "<h1>Authorization verification audit report</h1>",
    ]
    for n, (title, blocks) in enumerate(_sections(r)):
        if n:
            out.append(f"<h2>{e(title)}</h2>")
        for b in blocks:
            if isinstance(b, str):
                if b.startswith("Verdict:"):
                    cls = "pass" if r["verdict"]["status"] == "pass" else "fail"
                    out.append(f'<p class="{cls}"><strong>{e(b)}</strong></p>')
                else:
                    out.append(f"<p>{e(b)}</p>")
            else:
                head, rows = b
                out.append(
                    "<table><thead><tr>" + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr></thead><tbody>"
                )
                out += ["<tr>" + "".join(f"<td>{e(c)}</td>" for c in row) + "</tr>" for row in rows]
                out.append("</tbody></table>")
    out.append("</body></html>")
    return "\n".join(out) + "\n"


def sarif(r: dict[str, Any]) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for f in r["findings"]:
        res: dict[str, Any] = {
            "ruleId": f["rule_id"],
            "level": f["level"],
            "message": {"text": f["message"]},
            "partialFingerprints": {"findingId/v1": f["id"]},
            "properties": {},
        }
        if "location" in f:
            loc = f["location"]
            region = {
                k2: loc[k1] for k1, k2 in (("start_line", "startLine"), ("end_line", "endLine")) if k1 in loc
            }
            phys: dict[str, Any] = {"artifactLocation": {"uri": loc["path"]}}
            if region:
                phys["region"] = region
            res["locations"] = [{"physicalLocation": phys}]
        for k in ("hole_class", "target", "property"):
            if k in f:
                res["properties"][k] = f[k]
        results.append(res)
    rules = [{"id": i} for i in sorted({f["rule_id"] for f in r["findings"]})]
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "authztools", "version": __version__, "rules": rules}},
                "automationDetails": {"id": f"audit/{r['report_id']}"},
                "results": results,
            }
        ],
    }


def _action_cell(a: dict[str, Any], mixed: bool) -> str:
    """An effective-access action; with its own targets when they differ within the grant."""
    on = f"; on {', '.join(a.get('enforced_on', [])) or 'none'}" if mixed else ""
    return f"{a['action']} (by {'/'.join(a['by'])}{on})"

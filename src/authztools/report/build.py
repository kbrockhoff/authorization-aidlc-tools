"""Build the audit report (docs/design/audit-report.md) from tool results.

The report is assembled as plain JSON data, then validated against
docs/design/audit-report.schema.json before anything is written: the
schema is the contract. Arrays with ids are sorted by id, so diffs between
runs stay small, and the report id is derived from the input digests, so a
re-run on the same inputs is byte-identical apart from `run` and the
measured solver durations.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, cast

import jsonschema
import yaml

from authztools import __version__
from authztools.ir.policy import Rule
from authztools.lint.cedar.locate import policy_spans
from authztools.toolchain import Decision, ProofStatus, Toolchain, ToolInfo

SCHEMA_VERSION = "1.0.0"
ORDER = ["proof", "exhaustive", "tested", "none"]
RESULT = {
    ProofStatus.PROVED: "holds",
    ProofStatus.REFUTED: "violated",
    ProofStatus.UNKNOWN: "unknown",
    ProofStatus.ERROR: "error",
}
ROLE_OF_TOOL = {"cedar": "verifier", "cvc5": "solver", "dogwood": "lowering", "keto": "platform"}


def load_schema() -> dict[str, Any]:
    text = resources.files("authztools.report").joinpath("audit-report.schema.json").read_text()
    return cast("dict[str, Any]", json.loads(text))


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _rel(path: Path, *bases: Path) -> str:
    """Relative to the first base that contains it (the bundle, then the working directory)."""
    for base in bases:
        try:
            return path.resolve().relative_to(base.resolve()).as_posix()
        except ValueError:
            continue
    return path.as_posix()


@dataclass
class ReportBuilder:
    base: Path  # paths outside the bundle are reported relative to this directory
    bundle: Path  # paths inside the bundle are reported relative to it
    command: list[str]
    profile: str = "dev"
    started_at: str = ""
    finished_at: str = ""
    inputs: dict[str, dict[str, Any]] = field(default_factory=dict[str, dict[str, Any]])
    toolchain: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    properties: dict[str, dict[str, Any]] = field(default_factory=dict[str, dict[str, Any]])
    assumptions: dict[str, dict[str, Any]] = field(default_factory=dict[str, dict[str, Any]])
    targets: dict[str, dict[str, Any]] = field(default_factory=dict[str, dict[str, Any]])
    source_rules: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    links: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    effective: dict[str, Any] = field(default_factory=lambda: {"basis": "not computed", "principals": []})
    findings: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    proof_artifacts: dict[str, dict[str, Any]] = field(default_factory=dict[str, dict[str, Any]])
    compliance: dict[str, Any] | None = None

    # -- inputs and tools

    def add_input(
        self, path: Path, role: str, target: str | None = None, derived_from: Iterable[Path] = ()
    ) -> str:
        rel = _rel(path, self.bundle, self.base)
        item: dict[str, Any] = {"path": rel, "role": role, "sha256": sha256_file(path)}
        if target:
            item["target"] = target
        derived = [_rel(p, self.bundle, self.base) for p in derived_from]
        if derived:
            item["derived_from"] = derived
        self.inputs[rel] = item
        return rel

    def add_toolchain(self, infos: Iterable[ToolInfo]) -> None:
        self.toolchain = [
            {"name": "authztools", "version": __version__, "role": "orchestrator"},
            *(
                {
                    "name": "cedar-policy-cli" if t.name == "cedar" else t.name,
                    "version": t.version,
                    "role": ROLE_OF_TOOL.get(t.name, "platform"),
                    "sha256": t.sha256,
                    **({"notes": "features: " + ", ".join(t.features)} if t.features else {}),
                }
                for t in infos
            ),
        ]

    # -- properties, assumptions, findings

    def add_property(
        self,
        pid: str,
        title: str,
        kind: str,
        result: str,
        level: str,
        required: str,
        assumptions: list[str],
        evidence: list[dict[str, Any]],
        **extra: Any,
    ) -> None:
        p: dict[str, Any] = {
            "id": pid,
            "title": title or pid,
            "kind": kind,
            "result": result,
            "assurance": {"level": level},
            "required_assurance": required,
            "meets_requirement": result == "holds" and ORDER.index(level) <= ORDER.index(required),
            "assumptions": sorted(assumptions),
            "evidence": evidence,
        }
        if "domain" in extra:
            domain = extra.pop("domain")
            if domain is not None:
                p["assurance"]["domain"] = domain
        p.update({k: v for k, v in extra.items() if v not in (None, [], "")})
        self.properties[pid] = p

    def add_assumption(
        self,
        aid: str,
        category: str,
        statement: str,
        status: str,
        target: str | None = None,
        artifact: str | None = None,
        **validation: str,
    ) -> None:
        a: dict[str, Any] = {
            "id": aid,
            "category": category,
            "statement": statement,
            "validation": {"status": status, **validation},
        }
        if target:
            a["target"] = target
        if artifact:
            a["artifact"] = artifact
        self.assumptions[aid] = a

    def add_finding(self, rule_id: str, level: str, message: str, **extra: Any) -> None:
        f: dict[str, Any] = {"rule_id": rule_id, "level": level, "message": message}
        f.update({k: v for k, v in extra.items() if v is not None})
        self.findings.append(f)

    def add_proof_artifact(self, aid: str, kind: str, path: Path, prop: str | None = None) -> None:
        a: dict[str, Any] = {
            "id": aid,
            "kind": kind,
            "path": _rel(path, self.bundle, self.base),
            "sha256": sha256_file(path),
        }
        if prop:
            a["property"] = prop
        self.proof_artifacts[aid] = a

    # -- traceability

    def add_source_rules(self, rules: list[Rule], source: Path, agent_rules: set[str]) -> None:
        lines = source.read_text().splitlines()
        spans = {s.key: s for s in policy_spans("\n".join(lines))}
        rel = _rel(source, self.bundle, self.base)
        for r in rules:
            span = spans.get(r.id)
            loc: dict[str, Any] = {"path": rel}
            text = ""
            if span is not None:
                loc |= {"start_line": span.start_line, "end_line": span.end_line}
                text = " ".join(" ".join(lines[span.start_line - 1 : span.end_line]).split())
            plane = "agent" if r.id in agent_rules else ("admin" if _admin(r) else "data")
            item: dict[str, Any] = {"id": r.id, "effect": r.effect, "plane": plane, "location": loc}
            if text:
                item["sha256"] = hashlib.sha256(text.encode()).hexdigest()
            self.source_rules.append(item)

    def link(
        self, rule: str, target: str, relation: str, elements: list[str], note: str | None = None
    ) -> None:
        item: dict[str, Any] = {
            "rule": rule,
            "target": target,
            "relation": relation,
            "elements": sorted(elements),
        }
        if note:
            item["note"] = note
        self.links.append(item)

    # -- assembly

    def build(self) -> dict[str, Any]:
        findings = sorted(self.findings, key=lambda f: (f["rule_id"], f.get("property", ""), f["message"]))
        for n, f in enumerate(findings, start=1):
            f["id"] = f"F-{n:03d}"
        props = [self.properties[k] for k in sorted(self.properties)]
        targets = [self.targets[k] for k in sorted(self.targets)]
        inputs = [self.inputs[k] for k in sorted(self.inputs)]
        seed = "".join(i["sha256"] for i in inputs) + "".join(t.get("sha256", "") for t in self.toolchain)
        report: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "report_id": str(uuid.uuid5(uuid.NAMESPACE_URL, "authz-audit:" + seed)),
            "verdict": verdict(props, targets, findings),
            "run": {
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "command": self.command,
                "profile": self.profile,
            },
            "inputs": inputs,
            "toolchain": self.toolchain,
            "properties": props,
            "assumptions": [self.assumptions[k] for k in sorted(self.assumptions)],
            "targets": targets,
            "traceability": {
                "source_rules": self.source_rules,
                "links": sorted(self.links, key=lambda x: (x["rule"], x["target"])),
            },
            "effective_access": self.effective,
            "findings": findings,
            "proof_artifacts": [self.proof_artifacts[k] for k in sorted(self.proof_artifacts)],
            "waivers": [],
        }
        if self.compliance is not None:
            report["compliance"] = compliance_status(self.compliance, report)
        jsonschema.Draft202012Validator(load_schema()).validate(report)  # pyright: ignore[reportUnknownMemberType]
        return report


def _admin(r: Rule) -> bool:
    a = r.action
    ids = [str(cast("dict[str, Any]", x).get("id")) for x in cast("list[object]", a.get("entities", []))]
    if "entity" in a:
        ids.append(str(cast("dict[str, Any]", a["entity"]).get("id")))
    return "admin" in ids


# --------------------------------------------------------------------------- verdict and compliance


def verdict(
    props: list[dict[str, Any]], targets: list[dict[str, Any]], findings: list[dict[str, Any]]
) -> dict[str, Any]:
    """audit-report.md §5.3: fail on any non-holding property, insufficient
    assurance, unacknowledged untranslatable rule, or error finding."""
    reasons: list[dict[str, Any]] = []
    for p in props:
        if p["result"] != "holds":
            reasons.append({"code": f"property-{p['result']}", "ref": p["id"]})
        elif not p["meets_requirement"]:
            reasons.append(
                {
                    "code": "insufficient-assurance",
                    "ref": p["id"],
                    "detail": f"{p['assurance']['level']} < required {p['required_assurance']}",
                }
            )
    for t in targets:
        for u in t["untranslatable"]:
            if not u.get("acknowledged"):
                reasons.append({"code": "untranslatable-unacknowledged", "ref": f"{t['id']}:{u['rule']}"})
    for f in findings:
        if f["level"] == "error" and not f["rule_id"].startswith("verify/property-"):
            reasons.append({"code": "error-finding", "ref": f["id"]})
    return {"status": "fail" if reasons else "pass", "reasons": reasons}


def load_mapping(path: Path) -> dict[str, Any]:
    doc = cast("dict[str, Any]", yaml.safe_load(path.read_text()))
    if not isinstance(doc.get("controls"), list) or not doc.get("framework"):
        raise ValueError(f"{path}: a mapping needs `framework` and `controls`")
    return doc


def compliance_status(spec: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    """Each control with its evidence status (§10). The tool never claims a control is met
    beyond what the referenced evidence in this run shows."""
    props = {p["id"]: p for p in report["properties"]}
    targets = {t["id"]: t for t in report["targets"]}
    controls: list[dict[str, Any]] = []
    for c in cast("list[dict[str, Any]]", spec["mapping"]["controls"]):
        refs = [str(x) for x in cast("list[object]", c.get("evidence", []))]
        states: list[str] = []
        for ref in refs:
            if ref in props:
                p = props[ref]
                states.append(
                    "pass"
                    if p["result"] == "holds" and p["meets_requirement"]
                    else "missing"
                    if p["result"] == "not-run"
                    else "fail"
                )
            elif ref in targets:
                sp = props.get(targets[ref]["soundness"])
                if sp is None or sp["result"] == "not-run":
                    states.append("missing")
                else:
                    states.append("pass" if sp["result"] == "holds" and sp["meets_requirement"] else "fail")
            else:
                states.append("missing")
        if "fail" in states:
            status = "failing"
        elif states and all(s == "pass" for s in states):
            status = "met"
        elif "pass" in states:
            status = "incomplete"
        else:
            status = "absent"
        row: dict[str, Any] = {
            "framework": str(spec["mapping"]["framework"]),
            "control": str(c["control"]),
            "evidence": refs,
            "evidence_status": status,
        }
        if c.get("title"):
            row["title"] = str(c["title"])
        controls.append(row)
    return {"mapping": spec["path"], "controls": controls}


# --------------------------------------------------------------------------- effective access


def effective_access(
    tc: Toolchain,
    schema: dict[str, Any],
    policies: Path,
    entities: Path,
    enforced_on: Any,
    base: Path,
) -> dict[str, Any]:
    """Every principal x every resource entity x every applicable action, evaluated by Cedar
    with an empty request context. Grants that depend on the context (tool arguments) are not
    enumerated here; the properties and target sections cover them."""
    body = cast("dict[str, Any]", next(iter(schema.values())))
    actions = cast("dict[str, dict[str, Any]]", body.get("actions", {}))
    ents = cast("list[dict[str, Any]]", json.loads(entities.read_text()))
    by_type: dict[str, list[str]] = {}
    for e in ents:
        by_type.setdefault(str(e["uid"]["type"]), []).append(str(e["uid"]["id"]))
    requests: list[tuple[str, str, str, str]] = []
    for a, spec in sorted(actions.items()):
        at = cast("dict[str, Any]", spec.get("appliesTo") or {})
        for ptype in cast("list[str]", at.get("principalTypes", [])):
            for rtype in cast("list[str]", at.get("resourceTypes", [])):
                for p in by_type.get(ptype, []):
                    for r in by_type.get(rtype, []):
                        requests.append((f"{ptype}::{json.dumps(p)}", a, rtype, f"{rtype}::{json.dumps(r)}"))

    def decide(req: tuple[str, str, str, str]) -> tuple[tuple[str, str, str, str], list[str] | None]:
        p, a, _, r = req
        res = tc.cedar.authorize(policies, entities, p, f"Action::{json.dumps(a)}", r, {"input": {}})
        return req, (list(res.determining_policies) if res.decision is Decision.ALLOW else None)

    with ThreadPoolExecutor(max_workers=8) as pool:
        decisions = list(pool.map(decide, requests))
    grants: dict[str, dict[tuple[str, str], list[dict[str, Any]]]] = {}
    for (p, a, rtype, r), by in decisions:
        if by:
            grants.setdefault(p, {}).setdefault((r, rtype), []).append({"action": a, "by": sorted(by)})
    principals: list[dict[str, Any]] = []
    for p in sorted({q[0] for q in requests}):
        rows: list[dict[str, Any]] = []
        for (r, rtype), acts in sorted(grants.get(p, {}).items()):
            # per action, so a target that enforces one action is not credited with the others
            for x in acts:
                x["enforced_on"] = sorted(enforced_on(p, r, rtype, [x["action"]]))
            per: list[set[str]] = [set(cast("list[str]", x["enforced_on"])) for x in acts]
            every: set[str] = per[0].intersection(*per[1:]) if per else set()
            row: dict[str, Any] = {
                "resource": r,
                "resource_type": rtype,
                "actions": acts,
                "enforced_on": sorted(every),
            }
            rows.append(row)
        principals.append({"principal": p, "grants": rows})
    return {
        "basis": f"every principal in {_rel(entities, base)} x every resource entity in it x every "
        f"applicable action ({len(requests)} requests), evaluated by Cedar with an empty request context; "
        "exhaustive for this snapshot only; grants that depend on tool arguments are not enumerated",
        "principals": principals,
    }


_ID = re.compile(r"[^A-Za-z0-9_.:\-]")


def safe_id(text: str) -> str:
    return _ID.sub("-", text)

#!/usr/bin/env python3
"""Build the example G3b audit report for the reference policy.

The example is a *transcription* of the Cedar spike's last run
(spikes/policy-language/cedar, results/*.json and audit/audit-report.json)
into the report format specified in docs/design/audit-report.md. It
re-decides nothing: every result, hash and count comes from the spike's
own output files. Where the spike did not record something the design
requires (for example the LF grant that realises P6.table), the example
says so in a note rather than inventing it.

Writes, next to this script:
  reference-audit-report.json   the canonical report (validates against
                                ../audit-report.schema.json)
  reference-audit-report.md     the human-readable rendering
  reference-findings.sarif      the findings as SARIF 2.1.0

Usage: python3 docs/design/examples/make_reference_example.py
"""
import hashlib
import json
import os
import re
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
SPIKE = REPO / "spikes" / "policy-language" / "cedar"
SPIKE_REL = "spikes/policy-language/cedar"
RES = SPIKE / "results"

SPIKE_REPORT = json.loads((SPIKE / "audit" / "audit-report.json").read_text())
INV = json.loads((RES / "invariants.json").read_text())
I6 = {t: json.loads((RES / f"i6_{t}.json").read_text()) for t in ("lakeformation", "agentcore", "google")}
CASES = json.loads((RES / "cases.json").read_text())

TARGET_IDS = {"lakeformation": "aws-lf", "agentcore": "aws-agentcore", "google": "gcp-agent-gateway"}
TARGET_KIND = {"lakeformation": "lakeformation", "agentcore": "agentcore", "google": "google-agent-gateway"}


def rel(p):
    return os.path.normpath(f"{SPIKE_REL}/{p}")


def sha_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ---------------------------------------------------------------- inputs
ROLE = [
    (r"^policy/schema\.cedarschema$", "source-schema", None),
    (r"^policy/policies\.cedar$", "source-policy", None),
    (r"^policy/entities\.json$", "entity-snapshot", None),
    (r"^targets/lakeformation/", "target-plan", "aws-lf"),
    (r"^targets/agentcore/agentcore\.cedarschema$", "target-schema", "aws-agentcore"),
    (r"^targets/agentcore/policies/", "target-plan", "aws-agentcore"),
    (r"^targets/google/", "target-plan", "gcp-agent-gateway"),
    (r"^results/generated/lf_", "platform-model", "aws-lf"),
    (r"^results/generated/agentcore_bridge", "platform-model", "aws-agentcore"),
    (r"^results/generated/agentcore_plus_assumptions", "platform-model", "aws-agentcore"),
    (r"^results/generated/", "derived-model", None),
    (r"^verify/", "invariants", None),
    (r"^\.\./inputs/invariants\.md$", "invariants", None),
    (r"^\.\./inputs/expected-decisions\.yaml$", "expected-decisions", None),
]
MANIFEST = SPIKE_REPORT["what_was_verified"]["artifact_sha256"]


def inputs():
    out = []
    for p, h in MANIFEST.items():
        current = sha_file(SPIKE / p)
        if current != h:
            raise SystemExit(f"{p} changed since the spike run ({h[:12]} -> {current[:12]}); re-run the spike first")
        role, target = next((r, t) for pat, r, t in ROLE if re.search(pat, p))
        item = {"path": rel(p), "role": role, "sha256": h}
        if target:
            item["target"] = target
        if role in ("target-plan", "platform-model", "derived-model"):
            item["derived_from"] = [rel("policy/policies.cedar")]
        out.append(item)
    # Every input comes from the run-time manifest. A file the run did not
    # hash is never presented as run evidence.
    for required in ("../inputs/expected-decisions.yaml", "../inputs/invariants.md"):
        if required not in MANIFEST:
            raise SystemExit(f"spike manifest lacks {required}; re-run the spike's audit_report.py")
    ac_now = sorted(f"targets/agentcore/policies/{f.name}" for f in (SPIKE / "targets/agentcore/policies").glob("*.cedar"))
    ac_run = sorted(k for k in MANIFEST if k.startswith("targets/agentcore/policies/"))
    if ac_now != ac_run:
        raise SystemExit(f"AgentCore policy files differ from the verified run: {sorted(set(ac_now) ^ set(ac_run))}")
    return out


def toolchain():
    v = SPIKE_REPORT["what_was_verified"]["tool_versions"]
    return [
        {"name": "cedar-policy-cli", "version": v["cedar_cli"].split()[-1], "role": "evaluator"},
        {"name": "cedar-policy-symcc", "version": "0.9.0", "role": "verifier",
         "notes": "locked dependency of cedar-policy-cli 4.15.0, feature `analyze`"},
        {"name": "cvc5", "version": re.search(r"version ([0-9.]+)", v["cvc5"]).group(1), "role": "solver",
         "notes": v["cvc5"]},
        {"name": "cedar-spike-scripts", "version": "spike", "role": "orchestrator",
         "notes": f"Python {v['python']}; stands in for the production verifier"},
    ]


# ---------------------------------------------------------------- source rules
def source_rules():
    text = (SPIKE / "policy" / "policies.cedar").read_text().splitlines()
    starts = [(i, re.search(r'@id\("([^"]+)"\)', line).group(1)) for i, line in enumerate(text) if line.startswith("@id(")]
    rules = []
    for n, (i, rid) in enumerate(starts):
        end = i
        while not text[end].rstrip().endswith(";"):
            end += 1
        body = "\n".join(text[i:end + 1])
        effect = "forbid" if re.search(r"^forbid", body, re.M) else "permit"
        plane = "agent" if rid.startswith("A") or rid.endswith(".agent") else ("admin" if rid == "P7" else "data")
        rules.append({
            "id": rid, "effect": effect, "plane": plane,
            "location": {"path": rel("policy/policies.cedar"), "start_line": i + 1, "end_line": end + 1},
            "sha256": hashlib.sha256(re.sub(r"\s+", " ", body).strip().encode()).hexdigest(),
        })
    return rules


# ---------------------------------------------------------------- assumptions
ASSUMPTIONS = [
    ("T-CEDAR", "language-semantics", "Cedar semantics are those of the cedar-policy 4.15.0 Rust evaluator; SymCC is sound and complete for them per the Lean proofs in cedar-spec, which this run does not re-check.", None, None,
     {"status": "not-applicable", "reference": "cedar-spec Lean proofs"}),
    ("T-SOLVER", "solver", "cvc5 1.3.1 results are trusted. SymCC emits no proof certificate, so no result in this report can be re-checked independently of cvc5.", None, None,
     {"status": "unvalidated", "method": "no second solver re-check yet (intent OQ #4)"}),
    ("T-RANK", "encoding", "classification and clearance are ranks in 0..2, enforced by lint L2/L4; proofs quantify over all Long values.", None, None,
     {"status": "validated", "method": "lint L2/L4 on every run"}),
    ("T-ROWS", "experimental-feature", "Rows are modelled as one entity per region value; the row filter is the residual of Cedar's experimental partial evaluation, which is outside SymCC.", None, None,
     {"status": "partially-validated", "method": "expected-decision cases D-001, D-002, D-003 and D-010 compare the residual to the expected SQL filter"}),
    ("T-PRINCIPAL", "platform-model", "The agent acts as the end user: AgentCore OAuthUser JWT claims become principal tags as encoded in agentcore_plus_assumptions.cedar.", "aws-agentcore", "results/generated/agentcore_plus_assumptions.cedar",
     {"status": "unvalidated", "method": "differential test against a live gateway (planned)"}),
    ("T-DECIMAL", "platform-model", "Refund amounts reaching AgentCore carry at most 4 decimal places. AgentCore rounds a JSON number half-to-even to 4 places for the policy but passes the unrounded value to the tool (measured 2026-12-12). The spike translator emits A2's bounds exactly, so I6 holds for the value the tool receives only under this assumption.", "aws-agentcore", None,
     {"status": "unvalidated", "method": "conversion measured on a live gateway; input precision is not enforced anywhere", "reference": "spikes/platform-probes/agentcore-decimal/README.md"}),
    ("T-TOOLMAP", "hand-maintained-map", "The tool -> data dependency map (TouchesConfidential group, A1 @depends_on sales.customers:read) is maintained by hand.", None, "policy/policies.cedar",
     {"status": "unvalidated"}),
    ("T-OPENSET", "encoding", "I4 covers tools added later by including sentinel 'future' tool actions, together with lint L3 (permits name tools literally).", None, None,
     {"status": "validated", "method": "lint L3 on every run"}),
    ("T-LF", "platform-model", "Lake Formation semantics: grants combine as a union, LF-Tags inherit database -> table -> column, a full-table grant covers all rows.", "aws-lf", "results/generated/lf_model.cedar",
     {"status": "unvalidated", "method": "integration tests against a real account (planned)"}),
    ("T-LFBIND", "data-binding", "Directory and catalog bindings for the named roles and tables are as in lf_bindings.cedar.", "aws-lf", "results/generated/lf_bindings.cedar",
     {"status": "unvalidated"}),
    ("T-UAP", "platform-model", "Google UAP semantics: any DENY, then any ALLOW, default deny; DRY_RUN enforces nothing. Modelled in Python and checked only by enumeration.", "gcp-agent-gateway", None,
     {"status": "unvalidated"}),
    ("T-3LO", "out-of-model", "Compensating control for the Google gaps (ADR-0002, option a): the scopes of the delegated (3LO) end-user token limit what an untranslatable tool call can do downstream. Not enforcement; not established by this run.", "gcp-agent-gateway", None,
     {"status": "unvalidated"}),
    ("T-TOOLCHECK", "out-of-model", "Compensating control for the Google gaps (ADR-0002, option a): the CRM tools check the end user's role and the refund amount themselves. Not enforcement; not established by this run.", "gcp-agent-gateway", None,
     {"status": "unvalidated"}),
    ("T-UAP-DOMAIN", "finite-domain", "Google soundness is enumerated over the roles, tools and test-case inputs in the snapshot, not over all inputs.", "gcp-agent-gateway", None,
     {"status": "not-applicable"}),
    ("T-OUT", "out-of-model", "Outside the model: network paths to tools and data that bypass the gateways, direct S3 access to registered locations (unless modelled), and probabilistic controls (Model Armor, Semantic Governance).", None, None,
     {"status": "not-applicable"}),
]


def assumptions():
    out = []
    for aid, cat, stmt, target, artifact, validation in ASSUMPTIONS:
        a = {"id": aid, "category": cat, "statement": stmt, "validation": validation}
        if target:
            a["target"] = target
        if artifact:
            a["artifact"] = rel(artifact)
        out.append(a)
    return out


# ---------------------------------------------------------------- properties
TITLES = {p["id"]: p["property"] for p in SPIKE_REPORT["properties"]}
INV_ASSUMPTIONS = {
    "I1": ["T-CEDAR", "T-SOLVER", "T-RANK"],
    "I2": ["T-CEDAR", "T-SOLVER", "T-RANK", "T-TOOLMAP"],
    "I3": ["T-CEDAR", "T-SOLVER", "T-TOOLMAP"],
    "I4": ["T-CEDAR", "T-SOLVER", "T-OPENSET"],
    "I5": ["T-CEDAR", "T-SOLVER"],
    "R1": ["T-CEDAR", "T-SOLVER", "T-RANK"],
    "I7": ["T-CEDAR", "T-SOLVER", "T-DECIMAL"],
}
INV_RULES = {"I1": ["P3"], "I2": ["P6.table", "P6.column", "P6.row", "P6.agent"], "I3": ["A1"],
             "I4": ["A3"], "I5": ["P7"], "I7": ["A2.sales", "A2.finance"], "R1": ["P1.table", "P1.column", "P1.row"]}
RESULT = {"proved": "holds", "exhaustive-pass": "holds", "refuted": "violated", "error": "error"}


def prop(pid, title, kind, result, level, required, assumptions_, evidence, **extra):
    p = {"id": pid, "title": title, "kind": kind, "result": result, "assurance": {"level": level},
         "required_assurance": required, "assumptions": assumptions_, "evidence": evidence}
    order = ["proof", "exhaustive", "tested", "none"]
    p["meets_requirement"] = result == "holds" and order.index(level) <= order.index(required)
    if "domain" in extra:
        p["assurance"]["domain"] = extra.pop("domain")
    p.update(extra)
    return p


def properties():
    out = []
    for pid, r in INV["invariants"].items():
        out.append(prop(
            pid, TITLES[pid], "declared-requirement" if pid.startswith("R") else "invariant",
            RESULT[r["status"]], "proof", "proof", INV_ASSUMPTIONS[pid],
            [{"method": "symcc", "engine": "cedar-policy-symcc 0.9.0 + cvc5 1.3.1",
              "queries": r["queries"], "solver_seconds": r["seconds"]}],
            rules=INV_RULES[pid],
            defined_at={"path": "spikes/policy-language/inputs/invariants.md"} if pid.startswith("I") else
                       {"path": rel(sorted(k for k in MANIFEST if k.startswith(f"verify/{pid}_"))[-1])},
            statement="Encoded as " + ", ".join(rel(k) for k in sorted(MANIFEST) if k.startswith(f"verify/{pid}_"))
                      + " (each implies-query checks the policy against the matching encoding; hashes in inputs).",
        ))
    redundant = [k for k, v in INV["hygiene"].items() if v["redundant"]]
    dead = [k for k, v in INV["hygiene"].items() if v["dead"]]
    may_error = [k for k, v in INV["hygiene"].items() if v["may_error"]]
    if dead or may_error:
        raise SystemExit(f"H1 fails (dead={dead}, may_error={may_error}); the spike output has no counterexample to "
                         "transcribe, so the example is not regenerated")
    out.append(prop(
        "H1", "No dead rules and no rule that may error", "policy-hygiene",
        "holds", "proof", "proof", ["T-CEDAR", "T-SOLVER"],
        [{"method": "symcc", "engine": "cedar-policy-symcc 0.9.0 + cvc5 1.3.1"}],
        statement=f"Checked for each of the {len(INV['hygiene'])} source rules. Redundant rules ({', '.join(redundant)}) are reported as findings, not failures: they are deliberate defence in depth.",
    ))

    lf = I6["lakeformation"]
    out.append(prop(
        "I6.aws-lf", TITLES["I6.lakeformation"], "translation-soundness", RESULT[lf["soundness"]],
        "proof", "proof", ["T-CEDAR", "T-SOLVER", "T-LF", "T-LFBIND", "T-ROWS"],
        [{"method": "symcc", "engine": "cedar-policy-symcc 0.9.0 + cvc5 1.3.1",
          "queries": len(lf["queries"]), "solver_seconds": round(sum(q["seconds"] for q in lf["queries"]), 3),
          "environments": [" x ".join(q["env"]) for q in lf["queries"]],
          "artifacts": ["pa-lf-model", "pa-lf-bindings"]}],
        target="aws-lf",
        statement="For every principal, table/column/row, action and attribute value: LF model + bindings allows => source policy allows.",
    ))
    comp = lf["completeness"]
    out.append(prop(
        "C6.aws-lf", "Every source-allowed catalog request is allowed by the LF plan", "translation-completeness",
        "holds" if not comp["source_allows_lf_denies"] else "violated", "exhaustive", "exhaustive",
        ["T-LF", "T-LFBIND"],
        [{"method": "enumeration", "engine": "cedar-policy-cli 4.15.0", "total": comp["requests_checked"],
          "passed": comp["requests_checked"] - len(comp["source_allows_lf_denies"])}],
        target="aws-lf",
        domain={"description": "principal directory x catalog snapshot x {read, describe, write}",
                "size": comp["requests_checked"], "finite_by": rel("policy/entities.json")},
    ))

    ac = I6["agentcore"]
    out.append(prop(
        "I6.aws-agentcore", TITLES["I6.agentcore"], "translation-soundness", RESULT[ac["soundness"]],
        "proof", "proof", ["T-CEDAR", "T-SOLVER", "T-PRINCIPAL", "T-DECIMAL", "T-OPENSET"],
        [{"method": "symcc", "engine": "cedar-policy-symcc 0.9.0 + cvc5 1.3.1",
          "queries": len(ac["queries"]), "solver_seconds": round(sum(q["seconds"] for q in ac["queries"]), 3),
          "environments": [" x ".join(q["env"]) for q in ac["queries"]],
          "artifacts": ["pa-ac-assumptions", "pa-ac-bridge", "pa-ac-source"]}],
        target="aws-agentcore",
        statement="For every OAuthUser, tool (including sentinel future tools) and input: generated AgentCore policies + claim encoding allow => source policy allows.",
    ))

    g = I6["google"]
    out.append(prop(
        "I6.gcp-agent-gateway", TITLES["I6.google"], "translation-soundness", RESULT[g["soundness"]],
        "exhaustive", "proof", ["T-UAP", "T-UAP-DOMAIN"],
        [{"method": "enumeration", "engine": "spike Python UAP model", "total": g["requests_checked"],
          "passed": g["requests_checked"] - len(g["unsound"])}],
        target="gcp-agent-gateway",
        domain={"description": "roles x tools x expected-decision inputs", "size": g["requests_checked"],
                "finite_by": "principals in spikes/policy-language/cedar/scripts/gen_entities.py x tools and inputs of the agent_plane cases in spikes/policy-language/inputs/expected-decisions.yaml, plus one sentinel request for the unregistered tool export_all_customers"},
        shortfall_reason="No solver encoding of the UAP CEL subset yet (intent OQ #4); the domain enumerated is the test-case inputs, which is not the full input space.",
    ))

    passed = sum(c["pass"] for c in CASES)
    out.append(prop(
        "EXPECTED", "Expected-decision suite", "expected-decisions",
        "holds" if passed == len(CASES) else "violated", "tested", "tested", ["T-CEDAR", "T-ROWS"],
        [{"method": "test-suite", "engine": "cedar-policy-cli 4.15.0", "total": len(CASES), "passed": passed}],
        domain={"description": "spikes/policy-language/inputs/expected-decisions.yaml", "size": len(CASES)},
    ))
    return sorted(out, key=lambda p: p["id"])


# ---------------------------------------------------------------- targets
UT_REASONS = {"A1": ["end-user-attribute"], "A2.sales": ["tool-argument", "end-user-attribute"],
              "A2.finance": ["tool-argument", "end-user-attribute"], "P6.agent": ["end-user-attribute"]}


def targets():
    lf, ac, g = I6["lakeformation"], I6["agentcore"], I6["google"]
    google_ut = SPIKE_REPORT["target_equivalence"]["google"]["untranslatable"]
    gaps = {}
    for gap in g["completeness_gaps"]:
        rule = "A1" if gap["tool"] == "lookup_customer" else ("A2.finance" if gap["role"] == "finance_analyst" else "A2.sales")
        gaps.setdefault(rule, []).append(gap)
    return [
        {"id": "aws-lf", "kind": "lakeformation", "plan": [rel("targets/lakeformation/lf-plan.json")],
         "soundness": "I6.aws-lf",
         "completeness": {"requests_checked": lf["completeness"]["requests_checked"], "gaps": []},
         "untranslatable": [], "drift": {"status": "not-checked"}},
        {"id": "aws-agentcore", "kind": "agentcore",
         "plan": sorted(rel(k) for k in MANIFEST if k.startswith("targets/agentcore/policies/")),
         "soundness": "I6.aws-agentcore", "untranslatable": [],
         "deployment": {"engine_mode": "ENFORCE", "policy_enforcement_mode": "ACTIVE"},
         "drift": {"status": "not-checked"}},
        {"id": "gcp-agent-gateway", "kind": "google-agent-gateway", "plan": [rel("targets/google/uap-plan.json")],
         "soundness": "I6.gcp-agent-gateway",
         "completeness": {"requests_checked": g["requests_checked"],
                          "gaps": [{"rule": r, "count": len(v),
                                    "examples": [{"principal": f'role::"{v[0]["role"]}"', "action": f'crm___{v[0]["tool"]}',
                                                  "resource": 'Gateway::"crm"', "context": {"input": v[0]["input"]}}]}
                                   for r, v in sorted(gaps.items())]},
         "untranslatable": [
             {"rule": u["rule"], "reasons": UT_REASONS[u["rule"]], "detail": u["reason"],
              "handling": "omitted-permit" if "effect_on_target" in u else "compensating-control",
              **({"effect_on_target": u["effect_on_target"]} if "effect_on_target" in u else
                 {"compensating_control": u["compensation"]}),
              "acknowledged": True}
             for u in google_ut],
         "deployment": {"iamEnforcementMode": "ENFORCED", "oq8_option": "a (accept gap)"},
         "drift": {"status": "not-checked"}},
    ]


# ---------------------------------------------------------------- traceability
def ac_element(path):
    """'<plan path>#<Cedar policy @id>' for a generated AgentCore policy file."""
    pid = re.search(r'@id\("([^"]+)"\)', (SPIKE / path).read_text()).group(1)
    return f"{rel(path)}#{pid}"

def links(rules):
    tr = SPIKE_REPORT["traceability"]
    out = []
    for r in rules:
        rid = r["id"]
        for spike_t, tid in TARGET_IDS.items():
            recorded = tr.get(rid, {}).get(spike_t, [])
            if r["plane"] in ("data", "admin") and spike_t != "lakeformation":
                out.append({"rule": rid, "target": tid, "relation": "not-applicable", "elements": []})
            elif r["plane"] == "agent" and spike_t == "lakeformation":
                out.append({"rule": rid, "target": tid, "relation": "not-applicable", "elements": []})
            elif recorded and recorded[0].startswith("UNTRANSLATABLE"):
                out.append({"rule": rid, "target": tid, "relation": "untranslatable", "elements": [],
                            "note": recorded[0].split(": ", 1)[1]})
            elif recorded:
                plan = {"lakeformation": "targets/lakeformation/lf-plan.json",
                        "google": "targets/google/uap-plan.json"}.get(spike_t)
                els = [ac_element(e) if e.startswith("targets/") else f"{rel(plan)}#{e}" for e in recorded]
                relation = "expanded" if rid in ("A3", "P6.agent") and spike_t == "agentcore" else (
                    "narrowed" if spike_t == "lakeformation" and r["effect"] == "forbid" else "exact")
                out.append({"rule": rid, "target": tid, "relation": relation, "elements": els})
            else:
                out.append({"rule": rid, "target": tid, "relation": "narrowed" if r["effect"] == "forbid" else "exact",
                            "elements": [],
                            "note": "realised by the plan but the spike did not record which elements; the production translator must emit this link"})
    return out


# ---------------------------------------------------------------- effective access
def effective_access():
    principals = []
    for who, e in SPIKE_REPORT["effective_access"].items():
        grants = []
        for t, d in e["tables"].items():
            g = {"resource": f'Table::"{t}"', "resource_type": "Table",
                 "actions": [{"action": a, "by": by} for a, by in d["actions"].items()],
                 "enforced_on": ["aws-lf"]}
            if "columns" in d:
                g["columns"] = d["columns"]
            if d.get("row_filter"):
                g["row_filter"] = d["row_filter"]
            grants.append(g)
        for tool, d in e["tools"].items():
            g = {"resource": 'Gateway::"crm"', "resource_type": "Gateway",
                 "actions": [{"action": tool, "by": d["by"]}], "enforced_on": ["aws-agentcore"]}
            if d["note"]:
                g["conditions"] = "0.0 < context.input.amount <= " + ("10000.0" if "A2.finance" in d["by"] else "500.0")
            grants.append(g)
        principals.append({"principal": f'User::"{who}"', "grants": grants})
    return {"basis": f"every principal in {rel('policy/entities.json')} x every table and column in the catalog snapshot x every tool on gateway crm; exhaustive for this snapshot only",
            "principals": principals}


# ---------------------------------------------------------------- findings
def findings(rules):
    loc = {r["id"]: r["location"] for r in rules}
    out = []
    for k, v in INV["hygiene"].items():
        if v["redundant"]:
            out.append({"id": f"F-redundant-{k}", "rule_id": "verify/redundant-rule", "level": "note",
                        "message": f"{k} is redundant: removing it does not change any decision. Kept as defence in depth.",
                        "location": loc[k], "property": "H1"})
    for u in SPIKE_REPORT["target_equivalence"]["google"]["untranslatable"]:
        out.append({"id": f"F-untranslatable-{u['rule']}", "rule_id": "translate/untranslatable", "level": "warning",
                    "message": f"{u['rule']} is not enforced on gcp-agent-gateway: {u['reason']}",
                    "location": loc[u["rule"]], "target": "gcp-agent-gateway", "hole_class": "8c.16"})
    for rule in ("A2.sales", "A2.finance"):
        out.append({"id": f"F-numeric-bound-{rule}", "rule_id": "agentcore/numeric-bound-not-tightened", "level": "warning",
                    "message": f"{rule}: the AgentCore policy compares context.input.amount with lessThanOrEqual; AgentCore rounds the argument to 4 places but the tool receives the unrounded value, so amounts up to the bound + 0.00005 reach the tool. Emit lessThan, or declare 4-place inputs (assumption T-DECIMAL).",
                    "location": {"path": rel(f"targets/agentcore/policies/{rule}.cedar"), "start_line": 1},
                    "target": "aws-agentcore", "hole_class": "8b.11"})
    out.append({"id": "F-assurance-I6.gcp-agent-gateway", "rule_id": "verify/insufficient-assurance", "level": "error",
                "message": "I6.gcp-agent-gateway reached exhaustive assurance; proof is required.",
                "location": {"path": rel("targets/google/uap-plan.json"), "start_line": 1},
                "target": "gcp-agent-gateway", "property": "I6.gcp-agent-gateway"})
    return out


def proof_artifacts():
    items = [("pa-lf-model", "results/generated/lf_model.cedar", "I6.aws-lf"),
             ("pa-lf-bindings", "results/generated/lf_bindings.cedar", "I6.aws-lf"),
             ("pa-ac-assumptions", "results/generated/agentcore_plus_assumptions.cedar", "I6.aws-agentcore"),
             ("pa-ac-bridge", "results/generated/agentcore_bridge.cedarschema", "I6.aws-agentcore"),
             ("pa-ac-source", "results/generated/source_agent_in_bridge.cedar", "I6.aws-agentcore"),
             ("pa-i3-residual", "results/generated/I3_residual.cedar", "I3")]
    return [{"id": i, "kind": "derived-policy", "path": rel(p), "sha256": sha_file(SPIKE / p), "property": prop_}
            for i, p, prop_ in items]


def verdict(props, targets_, findings_):
    reasons = []
    for p in props:
        if p["result"] != "holds":
            reasons.append({"code": f"property-{ {'violated': 'violated', 'unknown': 'unknown', 'error': 'error', 'not-run': 'not-run'}[p['result']] }", "ref": p["id"]})
        elif not p["meets_requirement"]:
            reasons.append({"code": "insufficient-assurance", "ref": p["id"],
                            "detail": f"{p['assurance']['level']} < required {p['required_assurance']}"})
    for t in targets_:
        for u in t["untranslatable"]:
            if not u.get("acknowledged"):
                reasons.append({"code": "untranslatable-unacknowledged", "ref": f"{t['id']}:{u['rule']}"})
    for f in findings_:
        if f["level"] == "error" and f["rule_id"] != "verify/insufficient-assurance":
            reasons.append({"code": "error-finding", "ref": f["id"]})
    return {"status": "fail" if reasons else "pass", "reasons": reasons}


def main():
    ins = inputs()
    rules = source_rules()
    props = properties()
    bare = [p["id"] for p in props if p["result"] == "violated" and not p.get("counterexamples")]
    if bare:
        raise SystemExit(f"{bare} violated, but the spike output carries no replayable counterexample; "
                         "the reference outputs are left unchanged")
    tgts = targets()
    finds = findings(rules)
    report = {
        "schema_version": "1.0.0",
        "report_id": str(uuid.uuid5(uuid.NAMESPACE_URL, "authz-audit:" + "".join(i["sha256"] for i in ins))),
        "verdict": verdict(props, tgts, finds),
        "run": {"started_at": SPIKE_REPORT["generated_at"], "finished_at": SPIKE_REPORT["generated_at"],
                "command": [rel("run.sh")], "profile": "example (transcribed from the Cedar spike run)"},
        "inputs": ins,
        "toolchain": toolchain(),
        "properties": props,
        "assumptions": assumptions(),
        "targets": tgts,
        "traceability": {"source_rules": rules, "links": links(rules)},
        "effective_access": effective_access(),
        "findings": finds,
        "proof_artifacts": proof_artifacts(),
        "waivers": [],
    }
    (HERE / "reference-audit-report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    (HERE / "reference-findings.sarif").write_text(json.dumps(sarif(report), indent=2, ensure_ascii=False) + "\n")
    (HERE / "reference-audit-report.md").write_text(markdown(report))


# ---------------------------------------------------------------- renderings
def sarif(report):
    results = []
    for f in report["findings"]:
        r = {"ruleId": f["rule_id"], "level": f["level"], "message": {"text": f["message"]},
             "partialFingerprints": {"findingId/v1": f["id"]}, "properties": {}}
        if "location" in f:
            region = {k2: f["location"][k1] for k1, k2 in (("start_line", "startLine"), ("end_line", "endLine")) if k1 in f["location"]}
            r["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f["location"]["path"]}, **({"region": region} if region else {})}}]
        for k in ("hole_class", "target", "property"):
            if k in f:
                r["properties"][k] = f[k]
        results.append(r)
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "authz-verify", "version": "example",
                                          "rules": [{"id": i} for i in sorted({f["rule_id"] for f in report["findings"]})]}},
                      "automationDetails": {"id": f"audit/{report['report_id']}"},
                      "results": results}]}


def markdown(r):
    L = []
    v = r["verdict"]
    L += ["# Authorization verification audit report", "",
          "> Example generated by `docs/design/examples/make_reference_example.py` from the Cedar spike's",
          "> last run. Format: [docs/design/audit-report.md](../audit-report.md).", "",
          f"**Verdict: {v['status'].upper()}**  ", f"Report `{r['report_id']}` · run {r['run']['started_at']} · schema {r['schema_version']}", ""]
    if v["reasons"]:
        L += ["| Reason | Item | Detail |", "|---|---|---|"]
        L += [f"| {x['code']} | `{x['ref']}` | {x.get('detail', '')} |" for x in v["reasons"]]
        L += [""]
    L += ["## 1. Properties", "", "| ID | Property | Result | Assurance | Required | Met |", "|---|---|---|---|---|---|"]
    for p in r["properties"]:
        a = p["assurance"]["level"] + (f" ({p['assurance']['qualifier']})" if "qualifier" in p["assurance"] else "")
        if "domain" in p["assurance"]:
            a += f", n={p['assurance']['domain']['size']}"
        L.append(f"| {p['id']} | {p['title']} | {p['result']} | {a} | {p['required_assurance']} | {'yes' if p['meets_requirement'] else '**no**'} |")
    short = [p for p in r["properties"] if p.get("shortfall_reason")]
    if short:
        L += ["", "Below required assurance:", ""] + [f"- **{p['id']}**: {p['shortfall_reason']}" for p in short]
    cex = [p for p in r["properties"] if p.get("counterexamples")]
    L += ["", "Counterexamples: " + ("see below." if cex else "none (no property was violated)."), ""]
    L += ["## 2. Targets", ""]
    for t in r["targets"]:
        sp = next(p for p in r["properties"] if p["id"] == t["soundness"])
        L.append(f"### {t['id']} ({t['kind']})")
        L.append("")
        L.append(f"- Soundness (`{sp['id']}`): **{sp['result']}**, {sp['assurance']['level']}")
        if "completeness" in t:
            c = t["completeness"]
            gaps = ", ".join(f"{g['rule']} ({g['count']})" for g in c["gaps"]) or "none"
            L.append(f"- Completeness: {c['requests_checked']} requests checked; source-allowed but target-denied: {gaps}")
        for u in t["untranslatable"]:
            L.append(f"- Untranslatable **{u['rule']}** [{', '.join(u['reasons'])}] → {u['handling']}"
                     f"{' (acknowledged)' if u.get('acknowledged') else ' (**unacknowledged**)'}: {u.get('detail', '')}")
        L.append(f"- Drift: {t['drift']['status']}")
        L.append("")
    L += ["## 3. Assumptions and trust base", "", "| ID | Category | Assumption | Validation |", "|---|---|---|---|"]
    for a in r["assumptions"]:
        val = a["validation"]["status"] + (f": {a['validation'].get('method') or a['validation'].get('reference')}" if a["validation"].get("method") or a["validation"].get("reference") else "")
        L.append(f"| {a['id']} | {a['category']} | {a['statement']} | {val} |")
    L += ["", "## 4. Traceability", "", "| Source rule | Lines | " + " | ".join(t["id"] for t in r["targets"]) + " |",
          "|---|---|" + "---|" * len(r["targets"])]
    for s in r["traceability"]["source_rules"]:
        cells = []
        for t in r["targets"]:
            ls = [x for x in r["traceability"]["links"] if x["rule"] == s["id"] and x["target"] == t["id"]]
            cell = "; ".join(f"{x['relation']}" + (f" ({len(x['elements'])})" if x["elements"]
                             else (" (elements not recorded)" if x["relation"] not in ("not-applicable", "untranslatable") else ""))
                             for x in ls)
            cells.append("—" if cell == "not-applicable" else cell)
        L.append(f"| {s['id']} ({s['effect']}) | {s['location']['start_line']}–{s['location']['end_line']} | " + " | ".join(cells) + " |")
    L += ["", "Counts are generated elements; the JSON report lists each one.", "",
          "## 5. Effective access", "", r["effective_access"]["basis"] + ".", ""]
    for p in r["effective_access"]["principals"]:
        L.append(f"**{p['principal']}**")
        for g in p["grants"]:
            acts = ", ".join(f"{a['action']} (by {'/'.join(a['by'])})" for a in g["actions"])
            extra = []
            if g.get("columns"):
                extra.append("columns: " + ", ".join(g["columns"]))
            if g.get("row_filter"):
                extra.append(f"rows: `{g['row_filter']}`")
            if g.get("conditions"):
                extra.append(f"when `{g['conditions']}`")
            L.append(f"- `{g['resource']}`: {acts}" + ("; " + "; ".join(extra) if extra else "") + f" — enforced on {', '.join(g['enforced_on'])}")
        L.append("")
    L += ["## 6. Findings", "", "| Level | Rule | Message | Location |", "|---|---|---|---|"]
    for f in r["findings"]:
        loc = f"{f['location']['path'].split('/')[-1]}:{f['location']['start_line']}" if "location" in f else ""
        L.append(f"| {f['level']} | `{f['rule_id']}` | {f['message']} | {loc} |")
    L += ["", "## 7. What was verified", "", "| Input | Role | SHA-256 |", "|---|---|---|"]
    L += [f"| `{i['path']}` | {i['role']} | `{i['sha256'][:16]}…` |" for i in r["inputs"]]
    L += ["", "| Tool | Version | Role |", "|---|---|---|"]
    L += [f"| {t['name']} | {t['version']} | {t['role']} |" for t in r["toolchain"]]
    L += ["", "Proof artifacts kept: " + ", ".join(f"`{a['path'].split('/')[-1]}`" for a in r["proof_artifacts"]) +
          ". No solver certificates (SymCC emits none; assumption T-SOLVER).", ""]
    return "\n".join(L)


if __name__ == "__main__":
    main()

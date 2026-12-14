# Design: Verification Audit Report (G3b)

**Status:** Accepted (open question #9 decided 2026-12-13)
**Date:** 2026-12-12
**Tracks:** beads `authztools-kd4`; intent [G3b](../../intent.md#4-goals) and open question #9
**Schema:** [audit-report.schema.json](audit-report.schema.json) (JSON Schema 2020-12)
**Example:** [examples/reference-audit-report.md](examples/reference-audit-report.md)
([JSON](examples/reference-audit-report.json), [SARIF](examples/reference-findings.sarif))

## 1. Purpose

Every verification run writes an audit report. An auditor should be
able to accept it as evidence without re-running the tool and without
trusting its authors. That sets four requirements:

1. **It states exactly what was checked.** Every input is identified by
   content hash, along with the tool and solver versions.
2. **It never overstates.** A result is a pass only if the property
   holds at the required assurance level. Unknown, timeout, error and
   not-run are failures. Each result lists the assumptions it depends
   on.
3. **It can be checked independently.** Counterexamples reproduce with
   a single command. Solver inputs, and certificates where they exist,
   are kept in an evidence bundle. The report can be signed.
4. **A person can read it.** The Markdown/HTML rendering works on its
   own for an access review: who can do what, why, and on which
   targets.

## 2. Principles

- **The JSON report is the record.** The Markdown/HTML report and the
  SARIF file are renderings of it. The renderer works only from the
  JSON, so the human-readable report cannot say anything the JSON does
  not.
- **The report only collects.** Verification decides; the report
  collects, hashes and formats. The spike generators already work this
  way (`spikes/policy-language/cedar/scripts/audit_report.py`).
- **Failure is the default.** The verdict is `pass` only when no item in
  §5.3 fails. A missing required property counts as `not-run`, which is
  a failure.
- **No compliance claims.** The tool can map its evidence to framework
  controls (§10). It never states that a control is met.
- **Deterministic.** The same inputs and toolchain produce the same JSON
  bytes, apart from the `run` block (§8).

## 3. Outputs and evidence bundle

`authz verify --report <dir>` (and every stage that verifies, such as
`translate` and `drift`) writes:

```
<dir>/
  report.json            canonical report (schema below)
  report.md              human-readable rendering (report.html optional)
  findings.sarif         SARIF 2.1.0: lint + verify findings only
  evidence/
    inputs/              copies of every input in report.inputs, by path
    proofs/              proof_artifacts: SMT-LIB, solver logs, certificates,
                         derived models, query commands
    counterexamples/     one JSON file per counterexample, replayable
  report.intoto.jsonl    optional signed attestation (§9)
```

The bundle is self-contained. An auditor who has only the bundle can
re-hash every input, re-run every counterexample command, and re-solve
every kept SMT-LIB query with a solver of their choice.

## 4. Report contents

Top-level fields, each mapped to the G3b bullet it serves. The schema
holds the full definitions.

| Field | G3b requirement | Content |
|---|---|---|
| `verdict` | Unknown is reported as failure | `pass` or `fail`, plus one reason per failing item (§5.3) |
| `run` | Timestamp | Start/end time, argv, profile (`ci`, `release`, `drift`), git commit and dirty flag, CI run URL |
| `inputs` | What was verified | Path, role, SHA-256 and target for: source policy (`.cedar`, `.dw`), schema, entity/catalog/relationship snapshots, invariants, expected decisions, IR, each target plan, platform models, live state (drift) |
| `toolchain` | Tool and solver versions | Name, version, role and (where available) binary digest: our CLI, `cedar-policy`, `cedar-policy-symcc`, cvc5, `dogwood-cli`, a second solver, Keto for live diffs |
| `properties` | Each property and its result, with assurance level | §5 |
| `assumptions` | Assumptions and trust base | §6 |
| `targets` | Target equivalence; untranslatable rules | Per target: plan files, soundness property, completeness gaps, untranslatable rules and how each was handled, expected enforcement settings, drift result |
| `traceability` | Traceability | §7 |
| `effective_access` | Effective-access summary | Who can do what on which resources or tools, determining rules, columns, row filter, residual conditions, and which targets enforce it |
| `findings` | SARIF for findings | Lint and hole-class findings, located in the source |
| `proof_artifacts` | Keep proof artifacts | Content-addressed files in `evidence/proofs/` |
| `waivers` | (added) | Time-limited exceptions approved by a named person (§5.4) |
| `compliance` | Open question #9 | Optional control mapping (§10) |

## 5. Properties, assurance and verdict

### 5.1 Property record

Every check that can fail becomes a property, which keeps the verdict
rule uniform: invariants, declared requirements, policy hygiene (dead
rules, rules that may error), coverage, hole classes (§8 of the
intent), translation soundness and completeness per target, the
expected-decision suite, trace properties (Dogwood replay), and the
Keto live differential.

Each record carries:

- `result`: `holds`, `violated`, `unknown`, `error` or `not-run`.
- `assurance.level`: `proof` > `exhaustive` > `tested` > `none`.
  - When the level is `exhaustive` or `tested`, `assurance.domain` is
    required. It says what was enumerated, how many cases there were,
    and (for exhaustive) which input makes the domain finite. An
    exhaustive result is only as good as its domain, and the reader
    must be able to see that domain.
  - `assurance.qualifier: modulo-history` marks a SymCC result on a
    policy that has Dogwood temporal slots, which are treated as free
    booleans (ADR-0001 revision 1). Free slots over-approximate access,
    so a safety property proved this way holds for every history. What
    the proof does not establish is that a temporal forbid ever denies
    anything. The qualifier tells the reader that temporal limits got
    no credit.
- `required_assurance` and `meets_requirement`. When the property holds
  but below the required level, `shortfall_reason` is mandatory. That
  is how the report "lists, with a reason, any property that only
  reaches exhaustive or tested assurance" (intent §10).
- `assumptions`: the ids of the trust-base entries the result depends
  on (§6).
- `evidence`: method (`symcc`, `smt-encoding`, `enumeration`, `replay`,
  `test-suite`, `live-differential`, `lint`, `structural`), engine,
  query count, solver time, request environments covered, kept
  artifacts, and an optional `cross_check` by a second engine.
- `counterexamples`: at least one when the result is `violated` (§5.2).

### 5.2 Counterexamples

A counterexample is a concrete request plus everything needed to
replay it:

- `id`: a stable id, unique within the report, such as `cx-I2-1`. The
  evidence file is `evidence/counterexamples/<id>.json`, and the replay
  command selects the counterexample by this id.
- `kind`: `wrongly-allowed`, `wrongly-denied`, `target-exceeds-source`
  (a soundness failure) or `target-misses-source` (a completeness gap).
- `request`: principal, action, resource and context.
- `entities`: the **minimal** entity slice in Cedar JSON format. SymCC
  output lists every entity and can contain out-of-range values (spike
  finding: `clearance: 9223372036854775806`). The verifier must
  minimise the slice and clamp values to the domains that lint
  enforces, and then re-evaluate the counterexample with the concrete
  evaluator to confirm it before reporting it.
- `history`: for temporal properties, the prior events in Dogwood
  replay format.
- `expected` and `actual` decisions, and `determining_rules`.
- `reproduce`: one command that runs against the bundle, such as
  `authz explain --bundle . --counterexample cx-I2-1`.

Example: the I2 counterexample for seeded defect X1a in the Cedar spike
(P6 removed), after minimisation and clamping. The raw SymCC output is
in `spikes/policy-language/cedar/results/defects.json`.

```json
{
  "id": "cx-I2-1",
  "kind": "wrongly-allowed",
  "request": {
    "principal": "User::\"cx-1\"",
    "action": "Action::\"describe\"",
    "resource": "Table::\"t\""
  },
  "entities": [
    {"uid": {"type": "User", "id": "cx-1"},
     "attrs": {"role": "", "employment": {"__entity": {"type": "Employment", "id": "contractor"}},
               "clearance": 2, "domains": [{"__entity": {"type": "Domain", "id": "finance"}}],
               "regions": [], "pii_access": false, "can_write": false},
     "parents": []},
    {"uid": {"type": "Table", "id": "t"},
     "attrs": {"classification": 2, "database": {"__entity": {"type": "Database", "id": "d"}}},
     "parents": [{"type": "Database", "id": "d"}]},
    {"uid": {"type": "Database", "id": "d"},
     "attrs": {"domain": {"__entity": {"type": "Domain", "id": "finance"}}}, "parents": []}
  ],
  "expected": "deny",
  "actual": "allow",
  "determining_rules": ["P1.table"],
  "reproduce": "authz explain --bundle . --counterexample cx-I2-1"
}
```

### 5.3 Verdict

The verdict is `fail` if any of these is true. Each one becomes an
entry in `verdict.reasons`.

| Code | Condition |
|---|---|
| `property-violated` | Any property has `result: violated` |
| `property-unknown` / `property-error` | A solver returned unknown or timed out, or a check crashed |
| `property-not-run` | A property required by the profile was not run |
| `insufficient-assurance` | A property holds but below `required_assurance` |
| `error-finding` | Any finding at level `error` that no property already covers |
| `untranslatable-unacknowledged` | A rule could not be translated to a target, and configuration has not accepted that gap |
| `drift` | Live state differs from the plan (`drift` profile) |
| `waiver-expired` | A waiver used by this run has expired |

Schema validation checks only that `status` and `reasons` agree, and
that each property's `meets_requirement` matches its result and
assurance levels. A reader must still recompute the verdict from the
properties, targets, findings and waivers before relying on a `pass`.
The `authz` CLI will provide this check (`authz verify-report`), and the
example generator applies the same rules.

Default required assurance. A profile may raise these levels but never
lower them.

| Property kind | Required | Note |
|---|---|---|
| invariant, declared-requirement, policy-hygiene | proof | G3 |
| translation-soundness | proof | Success criteria: proven for all four targets. Google is `exhaustive` until the UAP CEL encoding exists, so the reference report fails today (see example) |
| translation-completeness, coverage | exhaustive | Over the catalog/principal/relationship snapshot |
| hole-class (live configuration checks) | exhaustive | Over the live state read in this run |
| live-differential (Keto) | exhaustive | Every request in the relationship snapshot |
| expected-decisions | tested | Regression only; never enough on its own to claim "no holes" |
| trace-property (Dogwood) | tested | Intent §5: trace properties are tested in the MVP. Rate, budget and prerequisite properties now reach `proof` through the window-aggregate abstraction (authztools-oe9); set `temporal.required_assurance: proof` to require it |

### 5.4 Waivers

Waivers are declared in a file under version control, so that they go
through review. Each waiver names the property, finding or
untranslatable rule it covers, a reason, an approver and an expiry
date. A waiver changes only the verdict: the property result stays as
it is, and the report lists the waiver next to it. A waiver whose date
has passed fails the run.

## 6. Assumptions and trust base

Every result depends on things the run did not establish itself. The
report lists them as records with an id, so that each property can
point to exactly the assumptions it relies on.

| Category | Examples from the spikes |
|---|---|
| `language-semantics` | Cedar semantics are those of `cedar-policy` 4.15; SymCC is sound and complete per the Lean proofs (not re-checked by us) |
| `solver` | cvc5 results are trusted; no certificate is kept |
| `platform-model` | LF union/inheritance model; AgentCore claim → tag encoding and JSON number → decimal conversion (`authztools-hl5`); UAP evaluation order; Keto depth semantics |
| `finite-domain` | The enumerated snapshot (catalog, principals, relationship graph) |
| `data-binding` | Directory and catalog bindings of named roles and tables |
| `encoding` | Rank encoding of classification levels; sentinel "future tool" actions |
| `hand-maintained-map` | Tool → data dependency map behind I3 |
| `experimental-feature` | Row filters from Cedar's experimental partial evaluation |
| `temporal` | Free temporal slots; session ID chosen by the caller. Under ADR-0002, temporal forbids are defence in depth only: no property takes credit for them, and each has a `DW-SESSION-1` note finding |
| `out-of-model` | Network paths that bypass gateways, probabilistic controls (Model Armor, Semantic Governance) |

Each assumption carries a `validation` status (`validated`,
`partially-validated`, `unvalidated`, `not-applicable`), the method
used, and the date of the last validation. For platform models, that
method is the differential test against the live platform that intent
§12 requires. The Markdown report sorts unvalidated platform models to
the top, because that is where a proof is weakest.

## 7. Traceability

- **Source rules** are identified by their Cedar `@id`. Each entry
  records its file, line span, effect, plane (data, agent, application
  or admin), and a hash of its whitespace-normalised text. Comparing two
  reports then shows which rules changed.
- **Links** connect each source rule to the generated elements on each
  target. An element is written as `<plan path>#<element id>`: an LF
  grant id, a data cells filter name, a Cedar policy name, a UAP rule
  index, an OPL permit, or a tuple set.
- The `relation` field says how the rule was realised:

  | Relation | Meaning |
  |---|---|
  | `exact` | Translated with the same meaning |
  | `narrowed` | LF realises deny by narrowing grants |
  | `expanded` | An action group was expanded to its current members; the plan must be regenerated when the tools change |
  | `folded-fail-closed` | An untranslatable condition was folded in the safe direction (permit leaf → false, forbid leaf → true) |
  | `untranslatable` | The rule cannot be expressed on this target |
  | `not-applicable` | The rule does not concern this target |

- **Completeness rule:** every (source rule, target) pair appears at
  least once, with `not-applicable` where the rule does not apply. A
  missing pair is a verifier error. This lets the reader trace both
  ways: from a rule to everything it generated, and from a grant back
  to the rule that caused it.
- Every generated element also carries its source rule id. Examples
  are `@source` on Cedar policies, the `description` prefix on UAP
  rules, and a tag or name on LF grants. The drift check can then
  attribute live elements to rules, and anything with no source rule is
  reported as "made outside the tool" (G7).

## 8. Formats, canonicalisation and versioning

- **JSON** (`report.json`) is canonical and validated against the
  schema before it is written. Arrays are sorted by their id, so diffs
  between runs stay small.
- **Markdown** (`report.md`) is always produced, because it renders in
  code review and CI. **HTML** is the same content with a stylesheet,
  for auditors who are not on Git. **PDF is not in the MVP**: print the
  HTML if one is needed. (Decided for OQ #9, 2026-12-13.)
- **SARIF 2.1.0** (`findings.sarif`) covers only `findings`, so that code
  hosts and editors can show them inline. Mapping:
  - `rule_id` → `ruleId`
  - `level` → `level`
  - `location` → `physicalLocation`
  - the finding `id` → `partialFingerprints`, so a finding keeps its
    identity across runs
  - `hole_class`, `target` and `property` → result `properties`
  - the report id → `automationDetails.id`
- **Digest:** the report digest is the SHA-256 of the
  [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) (JCS) canonical
  form of `report.json`. This is the digest that is signed.
- **Determinism:** with identical inputs and toolchain, the report is
  byte-identical except for `run`, `report_id`, and the measured
  durations in `evidence[].solver_seconds`. The comparison drops those
  fields first. CI can check determinism by verifying twice and
  comparing.
- **Versioning:** `schema_version` is semver.
  - Adding optional fields is a minor bump. Anything that could make an
    old reader misread a report (a new enum value in `result`, `verdict`
    or `assurance.level`, or a changed meaning) is a major bump.
  - The schema is closed (`additionalProperties: false`), so each minor
    version is published as its own file, `audit-report.schema.<major>.<minor>.json`.
  - A reader validates a report with the schema named by its
    `schema_version`. An older validator rejects a report that uses
    newer fields, and that rejection is intended: it must not silently
    ignore evidence it cannot read.

## 9. Signing and attestation

The signature is optional and on by default in the `release` profile
only; local runs do not sign. (Decided for OQ #9, 2026-12-13.)

- **Format:** an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)
  in a DSSE envelope.
  - `predicateType`:
    `https://github.com/kbrockhoff/authorization-aidlc-tools/attestation/authz-audit/v1`.
  - `predicate`: the canonical report.
  - `subject`: `report.json` itself, and **every target plan** (by
    digest).

  The plan subjects allow the apply pipeline to refuse a plan that has
  no passing attestation, before running IaC. That gives a deploy gate
  without the tool ever needing write credentials (intent §11).
- **Signing:** Sigstore keyless (`cosign attest-blob`) with the CI OIDC
  identity, logged in Rekor. Organisations that cannot use the public
  instance can sign with a KMS key instead. The tool calls `cosign`
  rather than implementing signing itself.
- **Auditor verification:**
  1. Run `cosign verify-blob-attestation` against the expected CI
     identity.
  2. Re-hash the inputs in the bundle.
  3. Optionally, re-solve the kept SMT-LIB queries.
- **Proof certificates.** SymCC emits none today (ADR-0001). The
  report says so through the `solver` assumption, and `proof_artifacts`
  holds only the derived models and query commands. When proof
  certificates or an exported SMT-LIB second-solver check become
  available (OQ #4), they go in `proof_artifacts` with kind
  `proof-certificate` or `smt-lib`, and they appear on the property as
  `evidence.cross_check`.
- **Retention.** Keep the bundle as a CI artifact, and for at least the
  audit period, in immutable storage such as an S3 bucket with Object
  Lock or an OCI registry. The report does not set the retention
  period; the organisation's audit policy does.

## 10. Compliance mapping (OQ #9)

The tool supports mappings without choosing a framework:

- A user-supplied mapping file, which is an input with role
  `compliance-mapping` and so is hashed, lists `(framework, control) →
  [property ids, hole classes, targets]`.
- The report shows each control with its evidence and an
  `evidence_status`:
  - `met`: every referenced item is present in this run and passed;
  - `failing`: any referenced item failed;
  - `incomplete`: nothing failed, but at least one referenced item did
    not run;
  - `absent`: none of the referenced items ran.
- The tool ships **no** default mapping. A mapping is a judgement
  about an organisation's control set, and the tool should not make it.
- Example mapping files (decided for OQ #9, 2026-12-13), in
  [examples/compliance/](examples/compliance/README.md):
  - SOC 2 CC6.1 and CC6.3;
  - ISO/IEC 27001:2022 A.5.15, A.5.18 and A.8.3;
  - NIST SP 800-53 AC-3, AC-6 and AC-6(10).

  AC-6(10), "Prohibit non-privileged users from executing privileged
  functions", replaces the originally proposed AC-6(9) ("Log use of
  privileged functions"), which verification does not evidence.

## 11. Effective-access summary

- **Scope.** The summary enumerates the principal directory against the
  catalog, tool and relationship snapshots, so it is `exhaustive` for
  that snapshot. Its `basis` field says so, and the summary makes no
  claim about principals outside the snapshot.
- **Grant entries.** Each entry gives:
  - the resource and its type;
  - each action with its **determining rules** (the "why");
  - the visible columns and the row filter, for tables;
  - any residual condition still checked at request time, such as a
    tool-argument bound, a context condition or a temporal condition;
  - `enforced_on`: the targets that actually enforce the grant.

  A grant the source allows but no target enforces is a visible
  completeness gap. This is where a reviewer sees, for example, that
  finance analysts' refunds are enforced on AgentCore but not on
  Google.
- **Access reviews.** In the Markdown, the summary is grouped by
  principal. A `--by resource` option groups it by resource instead,
  which suits data owners.
- **Diffs.** The G6 access diff uses the same entry shape. That keeps
  the review of a change and the periodic access review consistent.

## 12. Example

[`examples/make_reference_example.py`](examples/make_reference_example.py)
converts the Cedar spike's last run into this format and writes the
JSON, Markdown and SARIF outputs. The JSON validates against the
schema. Every result, count and hash comes from the spike's own output;
the script refuses to run if a spike input has changed since that run.
Two gaps are noted inside the example rather than filled in:

- **The verdict is FAIL.** Google soundness reached only `exhaustive`
  over the test-case inputs, and proof is required. That is the real
  state of the project. The report is designed to show this, not to
  hide it.
- **Traceability is incomplete.** The spike did not record which LF
  elements realise P1.column, P1.row, P6.* and P7. Those links have no
  elements and a note saying the production translator must emit them.

The example covers the data/agent reference policy only. The Keto
(`live-differential`) and Dogwood (`modulo-history`, `trace-property`)
property kinds are defined in the schema but do not appear in it.

## 13. Follow-ups

Tracked in beads:

- `authztools-5di`: counterexample minimisation, clamping and concrete
  re-evaluation (§5.2).
- `authztools-9pq`: the owner's decision on intent OQ #9 (frameworks,
  signing default, HTML/PDF). §8–§10 give the proposal.

Out of scope for this design: emitting the schema from the production
verifier (Python, ADR-0003), which is part of building the verifier itself. The
spike generators are not upgraded.

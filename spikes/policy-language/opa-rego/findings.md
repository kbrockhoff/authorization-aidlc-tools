# Findings: OPA / Rego language spike

Beads `authztools-n1f.10` · 2026-12-11 · OPA 1.23.2, Regal 0.43.0,
Z3 5.5.0 (Python) / 5.4.1 (CLI), Cedar CLI 4.15.0.

Every result below comes from `./run_all.sh`. Outputs are in `out/` and
a sample is in `audit/`. Anything not run is marked as such.

> Transcribed by the orchestrating session from the spike agent's
> report: the agent's harness did not allow it to write this file. The
> content is unchanged apart from formatting.

## 1. Summary

- **Scenario:** P1–P8 and A0–A4 take about 160 lines of Rego v1. All
  **36/36** expected decisions pass, including column sets and row
  filters. Row filters come from the compile API SQL target.
- **Encoder:** our Rego→Z3 encoder (`smt/rego2smt.py`, about 590 lines)
  covers a lint-enforced subset. It agrees with OPA on 36/36 cases and
  on 2000/2000 random differential inputs.
- **Invariants:** I1–I5 are **proved** over all attribute values, tool
  names and amounts, in two input models: schema-valid inputs and
  arbitrary JSON.
- **Defects:** all 6 source defects are detected, and every
  counterexample is confirmed by replaying it in OPA.
- **Targets:** all three were prototyped from partial-evaluation
  residuals.
  - Lake Formation: sound and complete, checked exhaustively.
  - Cedar: validates and passes 12/12 cases. Proved sound if decimals
    stay exact; refuted if AgentCore truncates to 4 decimal places.
  - Google: sound, with A0–A2 reported as untranslatable.
- **Weaknesses:**
  - There is no formal semantics; trust rests on our encoder, which is
    checked against OPA only by testing.
  - Naturally written Rego falls outside the subset: the blind W7 trial
    was correct but only partly provable.

## 2. Gates

| Gate | Result | Evidence |
|---|---|---|
| GATE-1 | **CONDITIONAL PASS (fragment only)** | There is no normative or formal semantics, so behaviour was pinned down by probing OPA: `true <= 500` and `null <= 500` are `true`, a call with an undefined argument is undefined, and `in` over an object checks values. One encoder bug (undefined-argument propagation) was found only by differential testing. |
| GATE-2 | **PASS** | 36/36 cases. P3 is a set rule, P4 comes from partial evaluation to SQL, and A2 states parameter bounds directly. |
| GATE-3 | **PASS (our own design)** | A capabilities file allows 11 of 207 built-ins, and 6 custom Regal rules enforce the subset. All 6 fire on `lint/fixtures/bad_agent.rego`. Queries are quantifier-free and take under 0.1 s each. Caveat: this is not the Rego people naturally write (see W7). |
| GATE-4 | **PASS** | Everything is Apache-2.0 OSS. The compile API SQL target works in OSS OPA 1.23.2. |

## 3. Scores

| ID | W | Score | Evidence |
|---|---|---|---|
| W1 | 25 | **3** | Proved I1–I5 in both input models. Counterexamples are minimized and confirmed by OPA. The policy diff (G6) finds witnesses for every mutant and proves the reference equivalent to itself. Dead/redundant-rule checks run, and conflicts are proved impossible. Not 4: there is no formal semantics or literature to cite, the encoder is ours, and its match with OPA is tested only. Not 2: every required invariant reached proof level in one session, though only for a heavily restricted, lint-enforced subset. |
| W2a | 7 | **4** | Partial-evaluation residuals over `input.resource` are directly LF-Tag expressions, with P6 folded in as narrowing. The SQL target gives data cells filters. The exhaustive I6 check over 672 requests is sound and complete. Costs: a synthetic `row_scope` tag, a DNF simplifier we wrote, and heuristic rule traceability. |
| W2b | 7 | **3** | Residuals over `input.args` become `context.input` conditions; `cedar validate` passes and 12/12 cases pass. But user-attribute conditions compile to role sets from the catalog snapshot, and A3 compiles only to forbids on registered tools. There is no native path from Rego to Cedar. |
| W2c | 6 | **3** | Classifying residual literals by `input.user`, `input.args` or `input.tool` gives a clean untranslatable report. Rego is not CEL, so it gets no CEL credit. |
| W3 | 10 | **3** | The audit report is generated entirely from artifacts. It has hashes, tool versions, per-property assurance levels, a z3 CLI re-check (20/20 unsat), traceability and an access matrix. No solver certificates. LF traceability is heuristic. |
| W4 | 10 | **3** | CNCF graduated; de-facto standard only (desk research). |
| W5 | 10 | **4** | All of these worked as documented: `check --strict` with schemas, capabilities, `fmt`, `parse` (JSON AST), the compile API SQL/UCAST targets, Regal custom rules and the LSP. Weaknesses: Python support (REST was used), and the Regal capabilities path resolves against the working directory. |
| W6 | 8 | **3** | `permit`/`deny` functions read well. Fail-closed idioms are subtle (`not x == v`, `is_number`), and deny-overrides is a lint-enforced convention. |
| W7 | 7 | **4 (n=1, provisional)** | **Blind agent:** passed `--strict` first try and got 36/36, but used `with` and free-form combining, so the agent-plane invariants were unprovable. **Spike author:** 3 validate iterations; errors were strict-mode unused arguments and Regal style findings. **Semantic hazards** such as `!=` in a deny or a missing `is_number` produce no OPA error; only the lint and SMT checks catch them. |
| W8 | 5 | **3** | Active releases; every `opa` maintainer is employed by Apple. |
| W9 | 5 | **2** | No AuthZEN, not CEL, no import/export. |

Weighted total: **319/500**.

## 4. Invariants

All claims below reached proof level (Z3 unsat) in both the schema and
untyped input models.

| Invariant | What was proved |
|---|---|
| I1 | Direct column read, table read, and the agent path. Table read assumes unique column names; the agent path assumes the tool runs as the end user. |
| I2 | Direct access, and access through any tool whose data manifest touches confidential data (unknown tools included). |
| I3 | Cross-plane, linking the two packages: an agent allowed to call `lookup_customer` for a user implies the data plane allows that user to read `sales.customers`. Also: only A1/A2 tools are ever allowed. |
| I4 | Destructive tools are denied for every tool name. `delete_customer` is denied even when its annotation is missing. |
| I5 | Admin actions are never allowed. |
| Conflicts | `eval_conflict_error` is proved impossible (structural). The pairwise exclusivity check is not implemented. |
| `row_ok` (P4) | Not SMT-encoded; checked exhaustively in the LF simulator. |

Policy findings (OPA-confirmed):

- A2 allows negative refunds.
- A2 is keyed on role name, so a contractor holding a sales role name
  can refund.
- Without `is_number`, `null` or `true` would pass `<=`.

## 5. Defects

| Defect | Detected by | Counterexample |
|---|---|---|
| X1a | I2 refuted (proof); cases D-011, D-012, T-002; diff | Contractor reads a confidential column |
| X1b | I2 refuted (proof); case D-012 | Contractor `describe`s a confidential resource |
| X2 | Case D-052 (test); diff (proof) | Principal with internal clearance reads a confidential finance resource |
| X3 | **Lint `tool-name-pinned`**; I2/I3/I4 refuted; cases T-002, T-011, T-014, T-015, T-030 | `delete_customer` with no annotation; tool name `""` |
| X4 | Cases T-011, T-015; diff | Refund with no amount |
| X5 | Coverage check | No principal can read the table (governed by default deny only); LF reports it as untagged |
| X6 | I2-agent and I3 refuted; case T-002 | `lookup_customer` on behalf of a contractor |
| Y1/Y2 | LF simulator (exhaustive) | 208 / 15 unsound requests |
| Y3 | Plan check only | — |
| Y4/Y5 | Google model | Shown unsound |

Lint caught only X3. A rule requiring permits to call `core.allowed`
would catch X6; it was not built.

## 6. Targets

- **Lake Formation:**
  - 30 grants and 5 data cells filters; sound and complete over 672
    requests.
  - Assumes: grants combine as a union, column tags override table
    tags, IAMAllowedPrincipals is revoked, and nothing bypasses LF
    through S3.
- **AgentCore Cedar:**
  - 3 permits and 1 forbid; validates; 12/12 cases on the Cedar CLI.
  - Exact decimals: proved sound and complete. Truncation to 4 decimal
    places: unsound (500.0000999 is allowed). Which one applies is
    unverified.
  - The Cedar side of the check is encoded from the IR, so the printer
    is in the trust base. SymCC was not used.
- **Google UAP:**
  - One DENY rule (A3); sound; 9/12 agent cases match. T-001, T-010 and
    T-012 differ, as the scenario expects.
  - A1/A0 and A2 are untranslatable, literal by literal. Compensating
    designs were not prototyped.

## 7. Spike questions

1. **Fragment:** yes. Built-ins are
   eq/equal/neq/lt/lte/gt/gte/assign/`in`/is_number/object.get. The 6
   Regal rules enforce:
   - the combining shape;
   - `default allow := false`;
   - no permit bypass;
   - no `else`, `with`, `every`, comprehensions, or iteration in
     decision rules;
   - agent permits pin the tool name;
   - no `!=` in a deny.

   Outside it in this policy: the `some` iteration in `columns`
   (encoded as one arbitrary element), `row_ok` (not encoded), and
   `object.get` (scalars only).
2. **SMT via `opa parse`:** yes. About 590 lines, validated on 36 cases
   plus 2000 random inputs. Not run against the OPA conformance suite
   or cvc5.
3. **Undefined values and conflicts:** each value carries a
   definedness flag, a type tag that follows Rego's sort order, and a
   payload per type. A body succeeds only if its value is defined and
   not false; `not` negates success. A call with an undefined argument
   is undefined; `default` makes a rule defined. Conflict errors are
   proved impossible structurally for this policy.
4. **Structural deny-overrides:** only through lint (combining-shape and
   no-bypass). Under that shape, an over-broad permit (X3) still cannot
   reach an annotated destructive tool.
5. **Residuals to LF and Cedar:** LF translates exactly, with a
   simplifier and the `row_scope` tag. Cedar A2 translates as
   `has amount && amount.lessThanOrEqual(decimal("500.0000"))`; whether
   that is sound depends on the platform's number model.
6. **Equivalence/diff:** yes, `smt/diff.py` produces gain and loss
   witnesses.
7. **VeriRego:** not investigated.

## 8. Approximations

- P6 is fail-closed: anyone not explicitly an employee is treated as a
  contractor.
- P3 covers `read` only.
- Only tables and columns are modelled; columns inherit domain and
  classification from their table.
- A2 is keyed on role name.
- A3 relies on annotations the server declares about itself.
- Agent permits pin the agent id.
- The tool data-dependency manifest is declared, not derived.

## 9. Effort

The session took about 3 h:

| Phase | Time |
|---|---|
| Setup | 10 min |
| Policy and cases | 20 min |
| Lint | 20 min |
| Encoder | 60–75 min, including 3 bug fixes (undefined arguments; object havoc producing a spurious I3 counterexample, caught by replay; location keys) |
| Invariants, defects, diff | 30 min |
| Targets | 45 min |
| Audit, W7, docs | 30 min |

Production estimate: **4–8 engineer-weeks**. That covers conformance
and differential testing in CI, map theory, string ordering, conflict
exclusivity, cvc5 and certificates, and lint hardening, plus upkeep per
OPA release. This is an estimate, not a measurement.

## 10. Risks

1. The encoder is the trust base; its match with OPA is only tested,
   and OPA semantics can drift.
2. Fragment escape and authoring ergonomics: deny-overrides is a
   convention, and `!=` in a deny fails open silently.
3. Maintainer concentration at Apple.

Also: platform number semantics (decimal truncation) affect every
language.

## 11. Open questions

- Does AgentCore truncate or reject numbers with more than 4 decimal
  places?
- Should the residual DNF become the neutral IR?
- Is per-clause partial evaluation fast enough for exact LF
  traceability?
- Should negative amounts and role/attribute independence become
  scenario invariants?
- The Google compensating designs were not prototyped.

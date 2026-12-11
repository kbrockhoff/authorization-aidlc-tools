# Findings: XACML 3.0 + ALFA spike (authztools-n1f.5)

Run 2026-12-11. All numbers come from artefacts produced by
`./run_all.sh` (about 92 s). Anything not run is stated as such.

> Transcribed by the orchestrating session from the spike agent's
> report: the agent's harness did not allow it to write this file. The
> content is unchanged apart from formatting.

## 1. Summary

- **Pipeline:** ALFA is compiled by a2x 0.1.2 (Rust, GPL-3.0, run as a
  tool only) into XACML 3.0, which AuthzForce Core 21.0.1 evaluates.
  36/36 expected-decision cases pass.
- **Encoder agreement:**
  - Our encoder is 440 lines and reads the same XML that AuthzForce
    runs.
  - It agrees with AuthzForce on 127/127 case sub-requests.
  - It agrees on 2000/2000 random requests, both at the root and for
    the 4-valued decision at `main`.
  - The random set had about 8% of attributes dropped and 84
    Indeterminate outcomes.
- **Invariants:** I1–I5 are proved (about 1 ms each).
- **Defects:** all six source defects are detected with
  counterexamples. Y1–Y5 are detected in the target models.
- **Targets:**
  - Lake Formation: exhaustively sound and complete.
  - AgentCore: proved sound, after the solver found a truncation bug.
  - Google: proved sound, with A0–A2 reported as untranslatable.

## 2. Gates

| Gate | Result | Evidence |
|---|---|---|
| GATE-1 | PASS, with a caveat | Extended Indeterminate (§7.11–7.14), Appendix C combining and 3-valued targets are encoded. They agree 2000/2000 at the 4-valued level. Caveat: `and`/`or` with an earlier Indeterminate argument is ambiguous. Strict left-to-right disagreed with AuthzForce on 8/2000; AuthzForce returns False if any argument is False, and the encoder adopted that. The root (deny-unless-permit) masks the difference |
| GATE-2 | PASS with approximations | 36/36, including column sets, row filters, A2 bounds, P6/A3 deny-overrides and P8/A4 default deny |
| GATE-3 | PASS | The fragment is defined by the encoder's `Unsupported` boundary, which also serves as the lint. In scope: Policy/PolicySet/Rule; 5 combining algorithms; eq/ord on str/int/dbl/bool; one-and-only; bag-size; is-in; at-least-one-member-of; starts-with; MustBePresent. Excluded: XPath, VariableReference, Issuer, higher-order bag functions |
| GATE-4 | PASS | AuthzForce is Apache-2.0. a2x is GPL-3.0, used as a tool. OASIS spec is free |

## 3. Scores

| ID | Weight | Score | Evidence |
|---|---|---|---|
| W1 | 25 | 4 | Proofs, relational I3, counterexamples, dead/redundant-rule detection (P7 is redundant against the default deny), access diff (equivalence) and target subsumption (I6). Not a 5 because no maintained analyzer exists and the encoder is ours |
| W2a | 7 | 3 | Exact plan, with the deny compiled to narrowed grants. But it comes from language-neutral semantic compilation (querying per tag combination), compiled per role snapshot, with coarse traceability |
| W2b | 7 | 3 | Needs a real translator: partial evaluation over the tool manifest, error guards, rank enumeration and decimal handling. Cedar CLI 12/12 (exact variant) |
| W2c | 6 | 3 | Explicit attribute categories make the untranslatable classification mechanical. No CEL |
| W3 | 10 | 3 | Rule ids flow to Cedar `@id/@source` and UAP descriptions. The report has hashes, assurance levels, counterexamples, trust base and effective access. Z3 proof logs are not kept |
| W4 | 10 | 3 | XACML is an OASIS Standard; ALFA is unratified; ACAL is still a CSD |
| W5 | 10 | 2 | a2x is single-maintainer with no LSP, formatter or test framework, and silently accepted a precedence error. AuthzForce is Java-only with one dominant maintainer |
| W6 | 8 | 3 | ALFA reads well; XML diffs are poor; ranks as integers and clause precedence hurt clarity |
| W7 | 7 | 3 | Proxy only: 2 compile iterations, 1 silent trap, 36/36 on first evaluation |
| W8 | 5 | 2 | Active OASIS TC, but one-maintainer tools and the ALFA IETF draft expired |
| W9 | 5 | 3 | Not exercised. An AuthZEN PDP exists (GPL-3.0). No CEL |

Total: **310/500**.

## 4. Results

### 4.1 Expected decisions

36/36 pass (`cases/results.md`).

- One request is made for the table, one per column, and one per region
  probe (US, EU, `__OTHER__`).
- Row filters are rendered as `region IN (...)`, or null when every
  probe is permitted.
- Obligations were not used, because they are opaque to analysis.
- How the per-request decisions are composed is part of the trust base.

### 4.2 Invariants

| Inv. | Result | Assurance | Notes |
|---|---|---|---|
| I1 | proved | proof | I1+ is also proved: a missing `pii_access` counts as false. The agent path relies on I3 plus the assumption that the tool backend reads as the end user (8b.7) |
| I2 | proved | proof | I2-direct covers any action on classRank=2. I2-agent covers tools with a confidential backing resource (the backing map is an assumption) |
| I3 | proved | proof | Relational two-request proof that the A1 inlining equals the P1/P6 decision for `sales.customers`. The A2 spec is proved, and permits are closed to the 2 tools |
| I4 | proved | proof | Open String tool name. I4-open (no permit for any unknown tool) is also proved |
| I5 | proved | proof | — |
| I6 Lake Formation | sound + complete | exhaustive | 574 cells |
| I6 AgentCore (sound variant) | sound | proof | — |
| I6 Google | sound | proof | Sound because no ALLOW rule is emitted |

Every refutation is decoded into a request. A second query restricted to
the 7 roles and the catalog gives counterexamples in scenario
vocabulary. There were no unknowns or timeouts.

### 4.3 Defects

| Defect | Detected | How | Counterexample |
|---|---|---|---|
| X1a | yes | I2-direct (proof); D-011/D-012 fail; access diff | `sales_contractor` read `sales.customers.segment` |
| X1b | yes | I2-direct (proof); D-012 fails | contractor describe `sales.customers` |
| X2 | yes | D-052 (test) and access diff (proof); no invariant covers it | `data_engineer` read `finance.ledger` |
| X3 | yes | I4-open, I2-agent, I3-* (proof); T-002/011/014/015/030 fail | `crm.export_all_customers` for a contractor. `delete_customer` stays denied because A3 still wins, so I4 holds |
| X4 | yes | I3-refund (proof); T-011/T-015 fail | refund for `sales_analyst_eu` with amount missing (the solver picked the missing case) |
| X5 | yes | Catalog coverage lint (exhaustive) plus proof that the policy is fail-closed | Under LF, no tag grant matches the untagged table. If IAMAllowedPrincipals is still active, every IAM principal can read it |
| X6 | yes | I2-agent, I3-lookup (proof); T-002 fails | contractor lookup |
| Y1 | yes | LF I6 (exhaustive) | 261 unsound cells |
| Y2 | yes | LF+IAM S3 bypass model (exhaustive) | `data_engineer` reads `hr.employees.national_id` |
| Y3 | yes | AgentCore model (proof) | LOG_ONLY allows any tool |
| Y4 | yes | Google model (proof) | — |
| Y5 | yes | Google model (proof) | — |

Detection uses only spike code plus Z3, at about 0.7 s per defect.

## 5. Approximations and combining algorithms

- **Combining structure:**
  - Root: deny-unless-permit.
  - `main`: deny-overrides, over the data-plane and agent-plane
    policies, which are also deny-overrides.
  - Deny rules: P3, P4, P6, P7, A3.
- **Ordered classification:** integer ranks 0/1/2. For Cedar these
  become enumerated string tags.
- **`regions = ALL`:** a sentinel value `ALL` in the regions bag.
- **Columns:** each column is its own resource, inheriting the table's
  tags.
- **A1:** the P1/P6 conditions for `sales.customers` are inlined,
  because XACML cannot evaluate a nested request. I3 proves the
  inlining is correct.
- **Categories:** agent in intermediary-subject, end user in
  access-subject, tool arguments in a custom category, annotations
  supplied from the manifest.
- **Fail-closed choices:**
  - `employment` is MustBePresent in P6/A1.
  - A missing `pii_access` is treated as false.
  - A missing `amount` gives Indeterminate, which becomes Deny.
- **Encoder model:**
  - Single-valued attributes carry at most one value.
  - Integers are unbounded (AuthzForce caps at 2^31−1).
  - Doubles are modelled as reals.

## 6. Targets

### (a) Lake Formation

- LF-Tags: domain, classification, pii, row_scope.
- 30 grants and 5 data cells filters. Nothing is grantable, and there
  is no ALTER/DROP.
- Grants are computed from the effective decision for each role × tag
  combination, so denies are already applied. Example: contractor
  SELECT is limited to `classification ∈ {internal, public}`.
- Row-filtered tables are tagged `row_scope=region`, and restricted
  roles get data cells filters.
- Untranslatable: A0–A4, which are out of scope for LF.
- Gap: P2 ("any principal") is compiled only for the 7 roles. Unknown
  principals get nothing, which is fail-closed.

### (b) AgentCore

- Output: one forbid for A3 (resolved to `crm___delete_customer` via
  the manifest) and three permits.
- Permits use `hasTag` guards, `domains like "*\"sales\"*"`, and
  `context.input has amount && lessThanOrEqual(decimal(..))`.
- Indeterminate is preserved: permits are `ok && cond`, forbids are
  `!ok || cond`.
- Exact variant: Cedar CLI 12/12, but Z3 refutes soundness because of
  4-decimal truncation (finance_analyst amount 10000.00009… becomes
  10000 and is allowed).
- Sound variant: proved sound, Cedar CLI 11/12. T-010 (amount = 500)
  now denies; this is the only completeness gap.
- With truncation, no translation can be both sound and exact. This is
  a target property and affects every candidate.

### (c) Google

- UAP rules:
  - DENY when `destructive_hint == true` on `crm`.
  - A defence-in-depth DENY by tool name, flagged 8c.5 because the
    annotation is self-declared.
  - No ALLOW rule.
- The binding enforces (no DRY_RUN key).
- Untranslatable, reported cleanly: A0, A1, A2sales, A2finance
  (end-user attributes and the `amount` argument).
- 9/12 agent cases match. The other 3 are covered by the untranslatable
  report.
- I6 is proved.

## 7. W7 proxy

- **Compile iterations:** 2. The first failed with "Conditions must
  evaluate to atomic booleans" on `stringBagSize(rowRegion) > 0`; using
  `integerGreaterThan` fixed it.
- **Silent trap:** in `clause a and b or c`, `or` binds looser, so the
  clause reads as `(a∧b) ∨ c`. a2x accepts it. It needs a second
  `clause`. Caught by reading the grammar before compiling.
- **First evaluation:** 36/36.
- **Mutations:** X1–X6 compiled first time.
- **Papercuts:** a2x keeps only the last comment line as the
  Description, and adds an a2x URL prefix to rule ids.
- This was not the fixed prompt-set measurement.

## 8. Answers to the spike questions

1. **ALFA→XACML 3.0 or ALFA→ACAL?** Recommend ALFA with XACML 3.0
   XML/JSON as the normative IR for now, and track ACAL.
   - ACAL is CSD01 (Feb 2026), with a CSD02 comment period open until
     Jan 2027.
   - There is no open ACAL PDP to differential-test against.
   - ACAL's simplifications (merged Policy/PolicySet, Boolean targets,
     notices) would simplify the encoder.
   - Whether ACAL changes Indeterminate or `and`/`or` could not be
     determined from the text read (Annex E not read).
2. **Can the fragment be stated precisely?** Yes: it is the encoder's
   `Unsupported` boundary. Every solver query took 5 ms or less.
3. **Does the encoding match a real PDP?** Yes, at 2000/2000, once
   AuthzForce's `and`/`or` reading is adopted.
4. **How do ordered classification and per-row/per-column decisions
   become LF artefacts?** Ranks become classification tags, column
   decisions become pii expressions, row decisions become data cells
   filters, and P6 becomes narrowing automatically. All verified
   exhaustively.
5. **Is a2x fit for CI?** It is usable: about 1 minute to build and
   11 ms to compile. But it is fragile: GPL, single maintainer, no LSP,
   and it silently accepts precedence errors. The Axiomatics toolchain
   was not tried.
6. **How readable is it?** ALFA is readable; XML is not. Reviews should
   pair ALFA diffs with an SMT access diff (`run_defects.access_diff`).

## 9. Effort log

| Step | Agent wall-clock |
|---|---|
| Setup | ~8 min |
| ALFA | ~4 min (219 lines) |
| Runner and cases | ~5 min |
| **SMT encoder** | **~3 min to first agreeing version, plus ~2 min on `and`/`or` semantics (440 lines)** |
| Invariants | ~3 min (313 lines) |
| Defects | ~4 min (170 lines) |
| Targets | ~12 min (LF 280, AgentCore 473, Google 208 lines) |
| Docs | ~10 min |

Human estimate (not measured): 3–5 days for a production encoder, plus
1–2 weeks for the harness, lint and proof logging. The main cost is
owning the encoder's correctness.

## 10. Risks

1. We own the verifier semantics. The spec is ambiguous and there is no
   maintained analyzer; differential testing is the only check.
2. The ecosystem is fragile: one-maintainer a2x and AuthzForce, ALFA
   unratified, ACAL in flux.
3. Translators are semantic compilers, and Lake Formation traceability
   is coarse. Cedar as the source would remove one translator.
4. Per-request composition is part of the trust base.
5. Target numeric semantics (AgentCore truncation) need an explicit
   decision.

## 11. Open questions

- Does AgentCore truncate, round or reject numbers with more than 4
  decimals?
- What does ACAL say on Indeterminate and `and`/`or`, and is there an
  ACAL PDP?
- Should the lint require MustBePresent on deny-condition attributes?
- Should Z3 proofs or cores be kept, or re-checked with cvc5?
- Is per-role LF compilation acceptable?
- Not run: AuthZEN round-trip, the Axiomatics toolchain, solver
  scaling, and the fixed W7 prompt set.

## Key files

- `README.md` (setup and reproduce commands)
- `alfa/policy.alfa`, `alfa/attributes.alfa`, `xacml/*.xml`
- `smt/xacml_smt.py`, `smt/invariants.py`, `smt/invariants-result.json`
- `cases/results.md` and `.json`; `defects/results.json`
- `targets/out/{lakeformation,agentcore/{exact,sound},google}/`
- `audit/audit-report.md` and `.json`
- `run_all.sh`, `.gitignore`

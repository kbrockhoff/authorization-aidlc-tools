# Findings: Cedar spike (ADR-0001, `authztools-n1f.6`)

Date: 2026-12-11. Tools: cedar-policy-cli 4.15.0 (features `analyze`,
`experimental`). Its lock file bundles cedar-policy-symcc **0.9.0**; the
newest crate is 0.9.1. Solver: cvc5 1.3.1. Glue code is Python 3.14.
Every claim below is reproduced by `./run.sh` (see
[README.md](README.md)), and the log of the last run is
`results/run.log`. Nothing was run against a live AWS or Google account.
All target semantics are models, listed as trust base.

> Transcribed by the orchestrating session from the spike agent's
> report: the agent's harness did not allow it to write this file. The
> content is unchanged apart from formatting, except that the weighted
> total is corrected from 376 to 386 (§10).

> **Addendum 2026-12-12 (`authztools-ptg`).** The scenario's A2 rule was
> tightened (`0 < amount`, employees only), and the spike's declared
> property R2 was promoted to the required invariant **I7** (refund
> authority). There are now 40 expected decisions (T-016 to T-019
> added), and two new seeded defects: X7 (no lower bound) and X8 (role
> name only). Re-run result: 40/40 cases pass, and I1–I5, I7 and R1 are
> proved. X4, X7 and X8 are each refuted by I7. X8 is caught only by
> the proof: no expected-decision case can see it, because no principal
> in the snapshot is a contractor holding a sales-analyst role. The
> tables below describe the original run and still say R2 and 36.

## 1. Summary

| Item | Result |
|---|---|
| Expected decisions | **36/36 pass** in the real Cedar evaluator, including column sets and row filters (`results/cases.json`) |
| Invariants I1–I5 | **proof** for all five (SymCC + cvc5, 34 queries, about 0.3 s total) |
| I6 Lake Formation | Soundness: **proof** (SymCC, under an LF semantics model + catalog bindings). Completeness: exhaustive over 518 catalog requests, no gaps |
| I6 AgentCore | Soundness: **proof**. The generated AgentCore Cedar ⊆ source, for all users and inputs and for the sentinel "future" tools |
| I6 Google | Soundness: **exhaustive** only (finite roles × tools × case inputs, Python model of UAP). A1, A2 and agent-P6 are reported untranslatable, as expected |
| Seeded source defects | X1–X6 all detected. X1, X3 and X6 by the required invariants (proof). X2 and X4 by tests, and by proof once a declared property (R1/R2) is added. X5 by schema conformance + lint |
| Target defects Y1–Y5 | All expressible and detected against the respective target model: Y1–Y3 by SymCC proof, Y4–Y5 exhaustively |
| W7 proxy | 2 edit/validate iterations to a valid policy. 36/36 on the first evaluator run. 1 semantic error found later by a SymCC proof |

## 2. Gates

| Gate | Result | Evidence |
|---|---|---|
| GATE-1 Precise semantics | **PASS (confirmed)** | The evaluator and SymCC used are the Lean-specified implementations, and behaviour matched the spec on every case. Desk research: `docs/research/candidates/cedar.md` |
| GATE-2 Expressive enough | **PASS, with approximations** (§3) | `policy/policies.cedar`; 36/36 cases; row filters and column sets are produced by Cedar (residuals and per-column decisions) |
| GATE-3 Analyzable fragment | **PASS (confirmed)** | SymCC compiled every scenario construct used: enum entity types, entity-attribute dereference (`resource.table.database.domain`), `decimal`, optional attributes + `has`, sets, tags, `like`, if-then-else, action groups. The fragment is strict validation (`cedar validate --validation-mode strict`) plus `scripts/lint.py`. Exclusions hit: the empty set literal `[]` (use `.isEmpty()`), and row-filter residuals, which come from partial evaluation rather than SymCC |
| GATE-4 Open | **PASS** | Apache-2.0 CLI and crates from crates.io; BSD cvc5 release binary; no service used |

## 3. Encoding and approximations

Files: `policy/schema.cedarschema` and `policy/policies.cedar`
(18 policies, each with an `@id`).

| Rule | Encoding | Approximation / note |
|---|---|---|
| classification / clearance | `Long` ranks 0/1/2 | Cedar has no ordered enum. Lint L2/L4 enforce 0..2 in policies and data. SymCC proofs quantify over all Longs, so the proofs hold anyway, but counterexamples may use out-of-range values (`clearance: -1`, `9223372036854775806`) |
| domain, region, employment | Enumerated entity types | A typo such as `"Contractor"` is a validation error, not a silent bypass |
| Domain inheritance | By reference: `resource.table.database.domain` | Not copied. Cedar dereferences entity attributes, and SymCC models that |
| P1/P2/P6 | Written three times (Table, Column, Row) | Cedar can't read attributes through `in`, so policies are written per resource type. This hurts reviewability (W6) |
| P3 | `Column` entities; `forbid read Column when pii && !pii_access` | The column set of a table read is the per-column decisions, aggregated by the runner and the LF translator |
| P4 | `Row` entities, one slice per region value; `forbid read Row when table has row_region_column unless regions has ALL or the row's region` | The row filter is the residual of **legacy partial evaluation** (`cedar partially-authorize` with `unknown("row.region")`). TPE (`cedar tpe`) rejected a partially known resource (an entity missing `region`). Residuals come out unsimplified, so `scripts/run_cases.py:residual_to_sql` simplifies them before producing SQL. Every case is cross-checked against concrete Row decisions |
| P5, P8 | Permit with conditions; default deny | — |
| P7 | `forbid (principal is User, action in Action::"admin", resource)` | Redundant with default deny (the hygiene check says so). Kept as defense in depth |
| A0/A1 | The principal of a tool call is the end user. A1 restates the data-plane condition for `read sales.customers` and carries `@depends_on` | Cedar can't call another rule. A0 is enforced by restatement, and **I3 proves the restatement** against a TPE residual of the data plane |
| A2 | `context.input has amount && context.input.amount.lessThanOrEqual(decimal("500.0"))` | `amount` is declared optional so that the policy must fail closed (T-015). Note that `decimal("500")` is **invalid**: it needs a fractional part. The Cedar and AgentCore research docs use that invalid form |
| A3 | MCP annotations become action groups (`Destructive`, `ReadOnly`); `forbid action in Action::"Destructive"` | Group membership would be generated from the tool annotations; it is hand-written here |
| A4 / I4 open set | Default deny, plus sentinel actions `crm___future_tool`, `…future_readonly_tool` and `…future_destructive_tool`, plus lint L3 (agent permits must name tools literally) | SymCC quantifies over a schema, so the sentinels stand in for tools added later, plus an argument that no policy can mention an unknown action except through a group, which L3 forbids for permits |
| P6 on the agent plane | Action group `TouchesConfidential` (tool → data dependency) | The dependency map is hand-maintained |
| T-030 (unknown tool) | Evaluated **without** schema validation, because request validation rejects unknown actions | Models a gateway that sees a tool before the policy is regenerated |

## 4. Expected decisions

`scripts/run_cases.py` writes `results/cases.json`: **36/36 pass**
(24 data-plane, 12 agent-plane). A table read returns the decision and
the determining policies, the readable columns (per-column
authorization) and the row filter (residual turned into SQL). For
example, D-003: allowed by P1.table; columns customer_id, region,
segment; row filter `region IN ('US')`.

## 5. Invariants

`scripts/verify.py` writes `results/invariants.json`. There is one SymCC
query per request environment, and "proof" means every environment was
VERIFIED.

| ID | Assurance | Method | Queries / solver time | Gives counterexamples |
|---|---|---|---|---|
| I1 PII | **proof** (direct path) | `implies(policies, verify/I1_pii.cedar)` on (User, read, Column) | 1 / 8 ms | yes |
| I1 via agent | Proof of I3 + an assumption | `lookup_customer` reads data on behalf of the user, so the data-plane I1 applies. Not modelled further | — | — |
| I2 contractors | **proof** | `implies` against the `I2_table`, `I2_child` and `I2_agent` envelopes in all 18 data and agent environments | 18 / 0.13 s | yes (X1, X6b) |
| I3 delegation | **proof** (for lookup_customer) | `cedar tpe` on `read Table::"sales.customers"` with an unknown principal gives residual policies (`results/generated/I3_residual.cedar`); then `implies(policies, residual)` in the lookup environment | 1 / 8 ms | yes (X3, X6a) |
| I4 destructive | **proof** over the schema including sentinels, plus lint L3 | `always-denies` for delete_customer and the 3 sentinel tools | 4 / 27 ms | yes (X3) |
| I5 admin | **proof** | `always-denies` for alter/drop/manage_tags/grant × resource types | 10 / 71 ms | yes |
| R1, R2 (declared extras) | **proof** | R1: clearance bound on read/describe. R2: refund bounds per role | 6 / 50 ms | yes (X2, X4) |

Rule hygiene (G3, `--hygiene`) found no dead rules, and no rule can
raise a runtime error (`never-errors`). Three forbids are **redundant**
given the current permits: P7, A3 and P6.agent. Removing any one of them
leaves the policy set equivalent in every environment. That is correct
(they are defense in depth), and it shows SymCC can report redundancy.

## 6. Seeded defects

`defects/run_defects.py` writes `results/defects.json`; the mutated
copies are in `defects/X*/`.

| ID | Detected | How (assurance) | Counterexample (abridged) | Effort |
|---|---|---|---|---|
| X1a: remove P6 | yes | I2 refuted (**proof**); D-011 and D-012 fail (test) | Contractor describes or reads a confidential Table | built-in |
| X1b: P6 only for `read` | yes | I2 refuted (**proof**); D-012 fails | Contractor user describes a Table with classification 2 | built-in |
| X2: any clearance | yes | D-052 fails (test). R1 refuted (**proof**), but only with the declared property; I1–I5 don't cover it | read on a Table whose classification > clearance | built-in + 1 declared property |
| X3: any crm tool | yes | I4 refuted (proof, via sentinel `crm___future_readonly_tool`); I3 and R2 refuted; lint L3; T-011, T-014 and T-015 fail | A sales user invokes a future tool. delete_customer itself stays denied by the A3 forbid | built-in + lint |
| X4: no amount bound | yes | T-011 fails (test). R2 refuted (**proof**, declared property) | Sales role, issue_refund, amount above 500 | built-in + 1 declared property |
| X5: untagged table | yes | Schema conformance rejects the entity data because `classification` is required, so any `cedar authorize` with that catalog fails. Lint L4 reports `Table::hr.compensation_bands` | n/a (coverage gap, no request). Under LF (reasoned, not executed): no tag-expression grant matches, so nobody gets access. If the account default (IAMAllowedPrincipals / "use only IAM access control" for new tables) is left on, every IAM principal with Glue/S3 access does | built-in |
| X6a: A1 ignores P6 and clearance (agent P6 forbid still present) | yes | I3 refuted (**proof**). No case fails, because defense in depth hides the contractor | A sales user with clearance 0 looks up a customer | built-in |
| X6b: same, without the agent P6 forbid | yes | I2 and I3 refuted (**proof**); T-002 fails | A contractor with domains [sales] invokes lookup_customer | built-in |

Target-layer defects are all expressible in the language and were
detected against the target model:

| ID | How it is expressed | Detection in this spike |
|---|---|---|
| Y1: IAMAllowedPrincipals has ALL on `sales` | The grant becomes a Cedar permit in the LF semantics model | `lf_translate.py --mutate Y1`: soundness **refuted** by SymCC, with a counterexample reading a `sales` PII column. The exhaustive check lists 44 extra accesses |
| Y2: S3 bypass for data_engineer on `hr/` | S3 read becomes a permit on all hr Columns | `--mutate Y2`: **refuted**, principal data_engineer. The extra accesses include `hr.employees.national_id` (an I1 violation) |
| Y3: AgentCore engine in LOG_ONLY | The effective policy becomes `permit(principal, action, resource)` | `targets/agentcore/y3_logonly.sh`: `implies` **refuted** for delete_customer and future_tool |
| Y4: UAP allow on `crm` without tool.name | Python UAP model | `google_translate.py --mutate Y4`: **refuted (exhaustive)**. issue_refund (amount 500.01, or amount missing) and export_all_customers are allowed. delete_customer stays denied by the annotation DENY rule |
| Y5: binding left at DRY_RUN | Python UAP model | `--mutate Y5`: **refuted (exhaustive)**; every denied call succeeds |

## 7. Target mappings

### (a) Lake Formation: `targets/lakeformation/lf_translate.py`

- **Output** (`targets/lakeformation/lf-plan.json`):
  - LF-Tags `domain`, `classification`, `pii` and `row_filtered`, with
    tag assignments from database to table to PII columns.
  - **25 tag-expression grants**.
  - **5 data cells filters**. For example, `orders__sales_analyst_us` is
    `region IN ('US')` with all columns, and
    `customers__sales_analyst_us` is `region IN ('US')` with the non-PII
    columns.
  - An admin section: data lake admins, and revoking
    IAMAllowedPrincipals.
- **Method: semantic compilation.**
  - The Cedar evaluator decides every point of the finite tag lattice
    (3 domains × 3 classifications × row_filtered × pii) for each role
    and action.
  - The allowed points are packed into tag expressions.
  - Denies (P3, P6) are compiled exactly, by narrowing the grants.
  - The row filter is the partial-evaluation residual.

  This is not a rule-by-rule structural translation. Each grant traces
  back to the set of policies that determined it.
- **I6 soundness: proof.**
  - The plan is re-expressed as Cedar in
    `results/generated/lf_model.cedar`.
  - `results/generated/lf_bindings.cedar` pins the attributes of the
    named roles and tables.
  - SymCC proves `lf_model + bindings ⇒ source` in the 6 data
    environments (0.18 s).

  The proof found two real bugs during the spike:
  - The bindings did not pin `row_region_column`.
  - The first P4 applied to rows of tables that have no row column,
    which LF can't express. P4 was changed to match the scenario's
    wording.
- **Completeness:** exhaustive over the 518 real catalog requests; no
  gaps.
- **Untranslatable:**
  - A0–A4 are agent-plane rules, not LF grants.
  - P7: LF has no deny, so it is enforced by the absence of grants plus
    admin configuration, which the target verifier has to check.
  - P3 and P6 translate exactly by narrowing.

### (b) AgentCore: `targets/agentcore/agentcore_translate.py`

- **Output:**
  `targets/agentcore/policies/{A1,A2.sales,A2.finance,A3,P6.agent}.cedar`,
  one statement per policy.
  - They validate strictly against a **reconstructed** AgentCore schema
    (`targets/agentcore/agentcore.cedarschema`). The real schema can't
    be exported, so its shape is UNVERIFIED.
  - The output uses namespace `AgentCore`,
    `principal is AgentCore::OAuthUser`, concrete
    `AgentCore::Action::"crm___…"` actions and
    `resource == AgentCore::Gateway::"<arn>"`.
  - Conditions use `context.input`, `decimal` and `has` guards.
- **Typed attributes become string tags:**
  - `domains.contains(sales)` becomes
    `getTag("domains") like "*\"sales\"*"`.
  - `clearance >= 2` becomes `getTag("clearance") == "2"`, using the
    finite rank domain.
  - Action groups are expanded to the current member tools.
  - Permits require `hasTag`.
  - Forbids fire when a tag is missing, written as
    `if hasTag then … else true`. The validator rejects the
    `!hasTag(x) || getTag(x)…` form.
- **Proof that output ⊆ source:**
  - A bridge schema (`results/generated/agentcore_bridge.cedarschema`)
    gives `OAuthUser` both the typed attributes and String tags.
  - The source agent policies are renamed into the bridge namespace.
  - The claim-encoding assumptions
    (`results/generated/agentcore_plus_assumptions.cedar`) say what a
    claim means when it is present.
  - SymCC returns **VERIFIED** in all 6 tool environments, including the
    sentinels, in 0.07 s. The proof was checked to be non-vacuous: the
    assumption set does not deny everything.
- **Seeded translator bugs:**
  - `--mutate LIKE`: the pattern `*sales*` without quotes (hole class
    8b.4). **Refuted**, with a string counterexample
    (`domains: "\"hr\"salesAAAA…\"finance\""`), which shows cvc5's
    string theory handles `like`.
  - `--mutate NOGUARD`: rejected by strict validation, as AgentCore
    would reject it at CreatePolicy.
- **I4 on the AgentCore output:** proved (always-denies for
  delete_customer and the sentinels).
- **Agent cases:** run against the generated AgentCore Cedar with JWT
  claims as tags, 12/12 match the expected decisions (the `agent_cases`
  field in `results/i6_google.json`).

### (c) Google UAP: `targets/google/google_translate.py`

- **`--mode accept`** (default; open question #8a). The plan
  `uap-plan.json` has two DENY rules for A3 and **no ALLOW rule**:
  - one on the annotation `destructive_hint == true`, which covers tools
    added later;
  - one by tool name, because annotations are self-declared (hole class
    8c.5).

  The untranslatable report lists **A1** (end user), **A2.sales /
  A2.finance** (tool arguments and end user) and **P6.agent** (end
  user). A4 is egress default deny. Soundness passes exhaustively, with
  10 completeness gaps: T-001, T-010 and T-012 give different decisions
  than on AgentCore.
- **`--mode role-class`** (#8b): one agent identity per role class.
  - A1 becomes an ALLOW rule for the class {sales_analyst_eu,
    sales_analyst_us}.
  - A2 stays untranslatable because of the argument bound.
  - Soundness passes exhaustively. T-001 now matches; T-010 and T-012
    remain gaps.
- **Assurance is only exhaustive** (Python model of UAP CEL). The UAP
  CEL subset is decidable, so a solver encoding is possible, but Cedar's
  tooling doesn't help; it would be our own encoding.

## 8. Sample G3b audit report

`scripts/audit_report.py` writes `audit/audit-report.md` and
`audit/audit-report.json`. They contain:

- SHA-256 hashes of the artifacts: source, schema, catalog, each
  generated plan and policy, and the trust-base files.
- Tool and solver versions, and a timestamp.
- Each property with its result and assurance level.
- The assumptions and trust base.
- Target equivalence, with the untranslatable list.
- Traceability from source rule to target.
- A per-role effective-access summary, with the determining policies as
  the "why".

Not done: signing, SARIF, and solver proof certificates (the SymCC CLI
exposes none).

## 9. W7 proxy

This is not the fixed-prompt measurement the ADR asks for. It is the
spike author's own count, written with the research docs in context.

| Iteration | Error | Fix |
|---|---|---|
| 1 | `decimal("500")` and `decimal("10000")` rejected: decimals need a fractional part | `decimal("500.0")` |
| 2 | Strict validation passes; 36/36 cases pass on the first evaluator run | — |
| 3 (semantic, found later by the LF soundness proof) | P4 applied to rows of tables without a row column | Added `when { resource.table has row_region_column }` |

Errors in Cedar generated by the translators:

- SymCC rejects the empty-set literal `[]`.
- The validator's flow typing rejects `!hasTag(x) || getTag(x)…`.

CLI gotchas:

- `--counterexample` must come before the subcommand.
- `symcc` exits 0 when a property DOES NOT HOLD.
- `cedar authorize` output can start with a blank line.

## 10. Scores

| ID | Weight | Score | Evidence |
|---|---|---|---|
| W1 Formal analyzability | 25 | **5** | Maintained SMT analysis with Lean-proved soundness and completeness. Proved I1–I5 and I6 (LF, AgentCore), plus implication, equivalence and redundancy checks with counterexamples (`results/invariants.json`, `results/i6_*.json`, `results/defects.json`). Caveats: one query per environment; I3 needs a TPE step; row filters come from partial evaluation outside SymCC; counterexamples are abstract and noisy |
| W2a Lake Formation | 7 | **4** | Exact narrowing of P3/P6, data cells filters from residuals, soundness proved, completeness exhaustive (`targets/lakeformation/`). Minus: rules per entity type, evaluation-based compilation, residual simplifier needed |
| W2b AgentCore | 7 | **4** | Same language. Translation is a mechanical AST rewrite (tags, namespace, group expansion, guards) with a SymCC subset proof (`targets/agentcore/`). Not an identity transform, because typed attributes have no AgentCore equivalent |
| W2c Google | 6 | **3** | Clean untranslatable report and annotation-based DENY. No relationship to CEL; only exhaustive checking (`targets/google/`) |
| W3 Audit evidence | 10 | **4** | `@id` traceability, determining policies on every decision, counterexamples, generated report (`audit/`). No proof certificates |
| W4 Standards/adoption | 10 | **2** | Desk research unchanged (CNCF Sandbox, AWS-native) |
| W5 Tooling | 10 | **4** | One CLI covers validate, format, authorize, partial evaluation, TPE and SymCC. Minus: TPE and partial evaluation are experimental; SymCC is 0.x and Rust-only; exit code on refutation |
| W6 Readability | 8 | **3** | permit/forbid with `@id` reads well, but rules are triplicated per resource type, ranks are bare integers, and the generated AgentCore conditions are dense |
| W7 LLM authoring | 7 | **4** (provisional) | §9: 2 iterations to valid, 36/36 on the first run. Needs the fixed prompt set |
| W8 Community | 5 | **4** | Desk research; CLI and crate releases are current (4.15.0, Nov 2026) |
| W9 Interop | 5 | **3** | Desk research; PARC ≈ AuthZEN; no CEL |
| **Total** | 100 | **386 / 500** (the agent's report said 376, an arithmetic error corrected by the orchestrator) | 5·25 + 4·7 + 4·7 + 3·6 + 4·10 + 2·10 + 4·10 + 3·8 + 4·7 + 4·5 + 3·5 |

## 11. Answers to the desk-research spike questions

1. **P3/P4 under SymCC, and P4 as a residual.**
   - P3: yes. I1 is proved over `Column` entities.
   - P4: properties of row slices are provable, since the Row
     environments are part of I2.
   - The row filter itself comes from **partial evaluation** with
     `unknown("row.region")`, using the legacy `partially-authorize`,
     because TPE couldn't model a partially known resource.
   - It is simplified and translated to `region IN ('US')`,
     cross-checked exhaustively, and becomes the data cells filter's
     `RowFilter.FilterExpression`.
2. **Classification encoding.** Long ranks, with lint checking the
   literals (L2) and the data (L4). Enum entity types work well for the
   unordered attributes. Proofs hold for all Longs; adding range
   assumptions would make counterexamples realistic. An entity-hierarchy
   encoding was not tried.
3. **One source producing both rich and AgentCore Cedar, with an
   `implies` proof.** Yes, both come from one policy set. SymCC proves
   AgentCore ⊆ source using a bridge schema plus claim-encoding
   assumptions, and those assumptions are trust base.
4. **A3 annotations and tools added later.**
   - Annotations become action groups in the source schema.
   - On AgentCore, groups are expanded to the current tool list at
     generation time, so the policies must be regenerated when tools
     change. G4b schema validation catches renamed tools.
   - A tool added later matches no permit; this is proved via the
     sentinels plus lint L3.
   - A *destructive* tool added later is denied by default deny until
     regeneration adds it to the A3 forbid.
   - On Google, the annotation-based DENY covers it immediately.
5. **Performance and API stability.**
   - 7–30 ms per query with cvc5 1.3.1. I1–I5 plus R1/R2 is 40 queries
     in 0.32 s.
   - The hygiene checks (per-policy never-matches, never-errors and
     redundancy) take about 3 s.
   - The whole `run.sh` takes about 100 s, dominated by roughly 2,000
     CLI process launches for concrete evaluation.
   - Stress tests on large policy sets were **not** run.
   - API: CLI 4.15.0 pins symcc 0.9.0 while 0.9.1 is out, and the
     `symcc` subcommand shape is new. Treat it as unstable.
6. **Implementation language.** Rust. SymCC, TPE and partial evaluation
   are Rust-only, and Go has none of them. This spike drove the CLI from
   Python, which works but costs a process per query. A production
   verifier should link `cedar-policy` and `cedar-policy-symcc`
   directly.

## 12. Effort log

Single agent session. Steps, in order:

1. Read the inputs: intent, ADR, scenario, research.
2. Installed the CLI with `cargo install` (about a 3-minute build) and
   cvc5.
3. Wrote the schema and policy (2 validate iterations).
4. Case runner: 36/36 on the first run.
5. SymCC invariants: all proved on the first run. Before trusting that,
   cvc5 was confirmed to really be invoked, with a wrapper that logs its
   calls and with a bogus solver path that makes the run fail.
6. Defects.
7. LF translator: 3 fix rounds, two of them real bugs found by SymCC.
8. AgentCore translator: 1 validator fix.
9. Google translator: path and parse fixes.
10. Audit report, then docs.

Custom code: about 1,400 lines of Python glue and translators. No Rust
code was needed.

## 13. Risks

1. **The proofs are only as good as the models and bindings around
   them.** I6 for LF and AgentCore rests on hand-written semantics
   models: LF tag matching, union and inheritance; AgentCore's
   claim-to-tag encoding; and the reconstructed AgentCore schema, which
   AWS doesn't export. A wrong model gives a wrong proof. The spike's
   own first bindings were wrong, and only an accidental refutation
   exposed it. Validate the models against real accounts before
   trusting the report.
2. **Row filters and A0 live outside SymCC.** P4 filters come from the
   *experimental* legacy partial evaluator through a pattern-based
   simplifier. A0 is enforced by restating data rules in agent rules,
   and I3 checks that only for rules tagged with `@depends_on`. Both are
   glue we would own, and TPE's inability to take a partially known
   resource is a gap.
3. **Tooling maturity and API churn.**
   - SymCC is 0.x.
   - The CLI exits 0 on a refuted property.
   - Counterexamples are noisy: they list all entities and can use
     out-of-range ranks.
   - There is no proof certificate.
   - Full verification needs Rust.

   CI must parse the output and pin versions, and the audit report can't
   yet carry independently checkable proofs.

Other risks: the reviewability cost of triplicating rules per resource
type, and the Google mapping gets no help from Cedar tooling (exhaustive
checking only).

## 14. Open questions

- Can TPE accept partially known entities (some attributes unknown), so
  that the row filter comes from the Lean-verified TPE instead of legacy
  partial evaluation?
- Can SymCC, through its Rust API, emit cvc5 proof objects for the
  audit report?
- Should I3 be generalized: derive `@depends_on` from the tool → data
  map and check every agent permit automatically?
- Would one typed-attribute → tag translator scale to arbitrary
  conditions? Today, `clearance` compared with a resource attribute
  rather than a literal is untranslatable.
- Should range assumptions (0..2 ranks) be a standard `forbid` preamble
  for every proof, so that counterexamples are realistic?
- What exactly is the real AgentCore schema shape (namespace,
  `OAuthUser` tags, action groups)? This must be confirmed on a live
  gateway.

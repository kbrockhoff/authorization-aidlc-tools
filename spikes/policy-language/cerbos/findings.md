# Findings: Cerbos language spike (authztools-n1f.13)

Date: 2026-12-11. Cerbos 0.58.0 (release binary, checksum verified), Z3
5.5.0 (Python) with 5.4.1 (CLI) as the re-checker, `dev.cel:verifier`
0.15.0, `cedar-policy-cli` 4.15.0. Every number here comes from a script
in this directory, and `./run_all.sh` reproduces all of them in about
40 s. Anything that did not run, or was not checked, is stated as such.

> Transcribed by the orchestrating session from the spike agent's
> report: the agent's harness did not allow it to write this file. The
> content is unchanged apart from formatting.

## 1. Summary

- The **reference scenario is fully expressible**. All **36/36**
  expected decisions pass on the real PDP, including readable columns
  and row filters. The generated Cerbos test suite (91 assertions under
  strict evaluation) also passes.
- **Cerbos has no formal tooling of its own.** We built a Z3 encoding of
  its combining semantics in Python (`verify/cerbos_z3.py`, about 730
  lines) from `internal/ruletable/check.go`. It **proves I1–I5** in
  milliseconds. It agrees with the PDP on **88/88** case decisions and
  **3000/3000** random multi-role requests, and it proves **16/16**
  PlanResources row filters equivalent to the policy.
- **The cross-role deny risk is real, and tests do not catch it.** Mutant
  X1c scopes P6 to `roles: [sales_contractor]` instead of `["*"]`, and
  mutant X1d does the same through a derived role. Both **pass all 91
  test assertions**. Z3 refutes I2 with a counterexample, and the PDP
  confirms it.
- **Google's CEL Verifier** helps only per expression, and only after
  attributes are flattened to typed variables (**13/13** correct). In
  the Cerbos-native `map(string,dyn)` form, 0.15.0 returns VIOLATED with
  counterexamples that the CEL runtime evaluates to `true`, so they are
  spurious. It knows nothing about Cerbos roles or combining.
- **Targets:**
  - **Lake Formation:** sound and complete (exhaustive, 448 checks).
  - **AgentCore Cedar:** sound and complete, **proved under a
    decimal-precision assumption**. Without it Z3 finds a real I6
    counterexample. The real Cedar CLI agrees on 204/204 requests.
  - **Google UAP:** A3 transfers by **attribute renaming only**. A0–A2
    are reported untranslatable, as expected.
- **Scores:** W1 = **3** (up from 2). Weighted total **288 / 500**
  (section 10). All four gates pass. GATE-1 passes only marginally
  (section 2).

## 2. Gates

| Gate | Result | Evidence |
|---|---|---|
| GATE-1 Precise semantics | **PASS (marginal), confirmed** | The combining layer is only in prose (`docs/.../evaluation.adoc`) plus Go code. It was encoded from `check.go` and cross-checked on 3088 requests with 0 disagreements. **Undocumented behaviour found:** with `strictEvaluation: true`, the decision depends on the *order* of the principal's roles (`verify/semantics_probe.py`: roles `[a,b]` gives DENY, `[b,a]` gives ALLOW). In the default lenient mode, a rule whose condition errors is skipped, so an erroring **DENY fails open**. This is documented in `engine.adoc` |
| GATE-2 Expressive enough | **PASS** | 36/36 (section 4). Column-level via a `column` kind, row-level via a `row` kind plus PlanResources, tool parameters via `R.attr.input.*` |
| GATE-3 Analyzable fragment | **PASS** | The scenario uses `==`, `!=`, `in`, `<=`, `&&`, `\|\|`, `!`, `has()`, and constant-map index. Our CEL parser *is* the subset lint: it rejects method calls, macros, functions other than `has`, scopes, role policies and action globs (`w7/probe.py`: `.contains()` gives "outside analyzable subset"). Every query is quantifier-free over strings, reals and booleans, and solves in under 10 ms |
| GATE-4 Open | **PASS** | Apache-2.0 binary and source. Everything ran offline except the downloads |

## 3. Encoding and approximations

Files: `policies/*.yaml`, `policies/_schemas/*.json`.

| Scenario element | Cerbos encoding | Approximation or assumption |
|---|---|---|
| Classification order | Exported constant `rank` and `C.rank[R.attr.classification] <= C.rank[P.attr.clearance]` | None |
| P1/P2/P5/P6 shared logic | Exported variables (`V.domain_ok`, `V.contractor_on_confidential`, and so on) | None |
| P3 PII columns | Separate resource kind `column` with `pii`. The PEP checks every column | **ASM-PEP-DATA**: the PEP intersects the table decision with the per-column decisions, and columns inherit `domain` and `classification` from the table (Cerbos has no resource hierarchy) |
| P4 rows | Kind `row`. PlanResources with `region` unknown gives `eq(region,"US")` → `region = 'US'` | "ALL" is modelled as the list element `"ALL"`. The expected `IN ('US')` and the planner's `= 'US'` are compared semantically |
| P6 deny | `EFFECT_DENY`, `actions: ["*"]`, **`roles: ["*"]`**, on every data kind | Needs a lint rule: an overriding deny must use `roles: ["*"]` or a derived role with `parentRoles: ["*"]`. The derived-role control variant was proved correct |
| P7 | Explicit `EFFECT_DENY`, `roles: ["*"]` | Default deny would suffice. The explicit deny guards against later allows |
| `policy_deployer` | Principal policy with an explicit DENY on everything | Principal policies are *final*, so a principal-policy ALLOW would override P6. The encoder models this |
| A0/A1 | Principal = end user. A1 re-states "user may read sales.customers" as P1∧¬P6, instantiated with `C.datasets.sales_customers` | Cerbos variables cannot be parameterised, so this is duplication. **I3 proves** the duplicate equals the table policy |
| A2 | `roles: [...]` plus `has(R.attr.input.amount) && R.attr.input.amount <= 500.0` | JSON numbers reach CEL as doubles. The int literal `500` also works in cel-go |
| A3 | DENY `roles: ["*"]` when `R.attr.annotations.destructive_hint == true` | **ASM-ANNOT**: the PEP normalises MCP annotations so both hints are present. The schema makes them required |
| A4 / P8 | Default deny. A tool that no rule names is denied | None |
| Agent identity | `R.attr.agent`, pinned in A1/A2 | One agent in the scenario |

## 4. Expected decisions

`scripts/run_cases.py`: **36/36 pass** (`out/pdp_results.json`).

- D-003 gives columns `[customer_id, region, segment]` and filter
  `region = 'US'`.
- T-010: the boundary 500 is allowed. T-011: 500.01 is denied. T-015: a
  missing `amount` is denied.
- The first run failed D-001, D-002, D-003 and D-010 on **string format
  only**, because the planner rewrites `in` with one value as `eq`. The
  runner then switched to semantic comparison.
- Cerbos test suite: **91/91**.

## 5. Formal analysis

### 5.1 Google CEL Verifier (`celverifier/`, `out/celverifier.txt`)

There are 13 checks. They cover non-vacuity, the I2 agent path, the A2
bound, I3 at expression level, the clearance order, I1 per column, a
refactoring equivalence, and I2 over a *hand-expanded* two-role
combining formula. Each check is also run against mutants X6, X4, X2 and
X1c.

| Environment | Correct vs expected | Notes |
|---|---|---|
| `map(string,dyn)`, no assumptions | 6/13 | Ill-typed counterexamples |
| `map(string,dyn)` with the schema as CEL guards | 9/13 | C4, C5, C7, C8 are **VIOLATED with spurious counterexamples**. The cel-java runtime evaluates the reported input to `true` (`out/celverifier_spurious_eval.txt`) |
| typed flattened variables | 10/13 | Fails where unconstrained strings make the map lookup error |
| typed + enum assumptions | **13/13** | 2–45 ms per check, with correct counterexamples for every mutant, including X1c |

Notes:

- 0.15.0 lacks `enableCegar` (it is only on `main`) and needs
  `setStandardMacros` for `has()`.
- It never returned INCONCLUSIVE.
- It works per expression. Roles, combining, principal policies and
  derived roles are outside its model; check C9 works only because the
  combining formula was expanded into CEL by hand.

### 5.2 Z3 encoding of Cerbos (`verify/cerbos_z3.py`)

What it models:

- principal policies (final)
- resource policy per kind, with default deny for an unknown kind
- per-role deny-overrides, and ALLOW from any role wins
- `roles: ["*"]`, named roles, and derived roles (`parentRoles`)
- CEL error semantics: commutative `&&`/`||`, missing attribute or map
  key is an error, cross-type `==` is false
- an erroring rule does not match (lenient mode)
- typing from the JSON Schemas (`required`, `enum`)
- dynamic types for `R.attr.input.*`

Strict mode only adds DENYs, so deny-shaped proofs carry over. Not
modelled: scopes, role policies, outputs, macros and extension
functions. Lint rejects all of these.

Cross-check (`verify/crosscheck.py`):

- 88/88 case decisions
- 3000/3000 random requests (353 allows), including multi-role
  principals, unknown roles, kinds, actions and tools, non-numeric or
  null amounts, and missing optional attributes
- every rule is reachable
- 16/16 PlanResources residuals proved equivalent for every region
  string

### 5.3 Invariants

The proof artifacts are `audit/smt/*.smt2`, re-checked by the z3 CLI.
All re-checks agree.

| Inv. | Result | Assurance | Notes |
|---|---|---|---|
| I1 PII | proved | **proof** (direct path) | Agent path holds under ASM-OBO: the tool reads data as the end user through the data-plane PEP. Hole 8b.7 is outside the model |
| I2 Contractor | proved | **proof** | Over `table`, `column`, `row`, plus the agent path via the tool→dataset manifest |
| I3 Delegation ceiling | proved | **proof** | Shared symbolic principal: `allow(invoke lookup) ∧ ¬allow(read sales.customers)` is UNSAT. A2 holds by construction |
| I4 No destructive | proved | **proof** | (a) `destructive_hint` means deny for all users, ids and inputs. (b) No ALLOW for any tool id outside the reviewed list (the open set) |
| I5 Admin closed | proved | **proof** | All kinds and principal ids |
| I6 | section 7 | LF exhaustive; AgentCore proof under an assumption; Google proof per tool | |

Every counterexample is automatically turned into a Cerbos request and
replayed on a PDP loaded with the mutant. Every replay gave ALLOW, which
confirms the counterexample is real.

### 5.4 P6 without `roles: ["*"]`

- X1c passes all 91 tests.
- Z3 refutes I2 in 2 ms. Counterexample: a contractor with any other
  role `describe`s a confidential hr table. The PDP gives **ALLOW**.
- Forced multi-role query: roles `[sales_analyst_us, sales_contractor]`,
  contractor, `read` on a confidential table. The PDP gives **ALLOW**,
  because ALLOW from another role wins.
- X1d (derived role with `parentRoles: [sales_contractor]`) is caught
  the same way.
- `parentRoles: ["*"]` is proved correct.

## 6. Seeded defects

| ID | Detected | How | Counterexample (PDP) |
|---|---|---|---|
| X1a | yes | tests (D-011, D-012) + proof (I2) | role `sales_analyst_us`, contractor, reads a confidential finance table → ALLOW |
| X1b | yes | tests (D-012) + proof (I2) | contractor `describe`s a confidential table → ALLOW |
| X1c | **proof only** | tests pass; proof (I2) | section 5.4 |
| X1d | **proof only** | tests pass; proof (I2) | role `sales_analyst_eu`, contractor, `describe`s a confidential sales table → ALLOW |
| X2 | yes | test D-052 + proof of supplementary property SP-P1 (I1–I5 miss it) | clearance `public` reads an internal table → ALLOW |
| X3 | yes | 5 tests + proof (I4b, I2, I3, SP-A2) | `sales_analyst_eu` invokes `crm.export_all_customers` → ALLOW. `delete_customer` stays denied by A3 |
| X4 | yes | tests (T-011, T-015) + proof (SP-A2) | `issue_refund` amount 1000000 → ALLOW |
| X5 | yes | exhaustive catalog/schema coverage | `hr.compensation_bands` is missing `classification`. The PDP denies everyone (schema `reject`). With the schema relaxed, Z3 proves no access, and P6/P2/P1 cannot match. LF tag grants never match it, so it is reachable only through Y1-style defaults |
| X6 | yes | test (T-002) + proof (I2, I3) | contractor in `sales` invokes `lookup_customer` → ALLOW |
| Y1 | model expresses it: yes | LF model, exhaustive | 243 unsound cells |
| Y2 | yes | LF model | `data_engineer` reads `hr.employees.national_id` via S3 |
| Y3 | expressible, not run | — | — |
| Y4 | yes | UAP model + Z3 per tool | tool added later is allowed |
| Y5 | yes | UAP model | `delete_customer` allowed |

Built-in Cerbos tooling (compile + tests) misses X1c, X1d and X5. Every
proof-level detection needed our own encoder.

## 7. Targets

### (a) Lake Formation

- **Grants:** 32 LF-Tag expression grants and 5 data cells filters.
- **Rows:** the filter comes directly from the PlanResources AST.
  Restricted principals' tag grants carry `row_filtered=false`, so the
  union of grants cannot widen a filter.
- **Tables:** the table-kind residual keeps the rank map index, so the
  translator enumerates the finite tag space through the PDP and
  compresses the result into AND-of-OR expressions.
- **P6:** becomes narrowing.
- **I6:** exhaustive over 448 checks, sound and complete. The trust base
  is ASM-LF-1..5.
- **Untranslatable or notes:**
  - P7 holds by absence plus a drift check.
  - P6 is exact only because principal attributes are static per IAM
    role.
  - LF has no column-level DESCRIBE.
  - New row-filtered tables fail closed until the plan is regenerated.

### (b) AgentCore Cedar

- **Output:** 5 statements: 3 permits; a forbid for A3, with the
  annotation resolved at compile time; and a forbid for the
  `policy_deployer` principal policy.
- **Error semantics:** each condition is compiled to "evaluates to true
  without error", and every tag and context access is guarded, so no
  policy can error. An erroring `forbid` would be skipped, so this
  prevents a fail-open.
- **Translator bugs the checks caught:**
  1. Unflattened conjunctions dropped A1/A2 (fail-closed).
  2. Precedence: `!x == y` (caught by the Cedar CLI on T-001).
  3. Principal policies were ignored (refuted by the Z3 proof).
- **I6:**
  - proved sound and complete under ASM-CLAIMS and ASM-DEC-4DP
  - without ASM-DEC-4DP, REFUTED: amount `10000.00009999…` truncates to
    `10000`. Truncation is from the docs and not verified live
  - real Cedar CLI differential: 204/204
- **Mismatch:** a Cerbos role-scoped DENY has no exact Cedar equivalent.
  A Cedar `forbid` applies even when the user holds other roles, so it
  is stricter.

### (c) Google UAP

- **CEL alignment:** CEL becomes CEL by attribute renaming. A3 becomes
  `destination.agent_registry.mcp_server.tool.annotations.destructive_hint == true`
  unchanged. 1 of 4 agent rules transfers directly. The 3 allows need
  end-user attributes or roles (`P.*`) and argument values
  (`R.attr.input.amount`).
- **Untranslatable report:** A0, A1 and A2, with per-reference reasons.
  A4 is native.
- **I6:** sound (proof per tool over all users and inputs). Agent cases:
  9/12 match, and the three gaps fail closed.
- **Not prototyped:** compensating design #8(b).

## 8. Audit report

`audit/report.md`, `report.json` and `findings.sarif`. Contents:

- hashes of the sources, the encoder (acting as the IR) and the target
  plans
- versions and a timestamp
- each property with its assurance and SMT artifacts, re-checked
  independently
- the cross-checks and the I6 result per target
- the untranslatable table and the coverage gaps
- 13 named assumptions
- traceability
- an effective-access summary

Gaps:

- LF traceability is coarse, because Cerbos metadata names only the
  matched policy, not the rule.
- There is no signing.

## 9. W7 proxy

- The spike's own policies had 0 compile errors and passed 91/91 on the
  first try.
- Probe of 7 typical mistakes:
  - **Caught by `cerbos compile`:** `effect: ALLOW`, and a rule without
    roles.
  - **Pass compile:** `.contains()`, an attribute typo in the P6 deny,
    the action typo `raed`, and `pii == "false"`. Tests catch them, but
    the attribute typo is caught only because the test suite uses strict
    mode; in lenient production the deny silently never matches.
  - **Z3 lint, reachability or invariants catch all of these.**
  - The int literal `500` is fine.
- `compile` does not check attribute references against the schemas.

## 10. Scores

| ID | Weight | Score | Evidence |
|---|---|---|---|
| W1 Formal analyzability | 25 | **3** | Partial tooling (the per-expression CEL Verifier). Full proofs needed our encoder, about 730 lines, cross-checked on 3088 requests. No formal semantics of the combining layer |
| W2a Lake Formation | 7 | **4** | Rows translated directly (16/16 equivalence proved). Tables need finite-domain expansion. Exhaustive I6 sound and complete |
| W2b AgentCore | 7 | **3** | Translator hazards (error semantics, annotations, role-scoped deny, decimals). Proved under assumptions; Cedar CLI 204/204 |
| W2c Google | 6 | **4** | CEL to CEL by renaming; clean untranslatable report |
| W3 Audit evidence | 10 | **3** | PDP gives policy-level meta. The report and re-checked artifacts are ours |
| W4 Standards | 10 | **1** | Single vendor |
| W5 Tooling maturity | 10 | **3** | Strong test framework, JSON Schemas with YAML LSP, signed releases, PlanResources. Go-only compile, no formatter, `compile` misses attribute typos |
| W6 Readability | 8 | **3** | Readable YAML and CEL, but subtle non-local deny semantics (X1c looks harmless in review) |
| W7 LLM authoring | 7 | **3** | Proxy only |
| W8 Community | 5 | **2** | Active, single vendor |
| W9 Interop | 5 | **3** | AuthZEN endpoints work, but the `cerbos` property leaks into `principal.attr` and breaks strict schemas (22/36). Relaxed: 34/36, with T-010 and T-012 denied via AuthZEN but allowed natively (root cause unknown). CEL helps Google. No import/export |
| **Total** | | **288/500** | |

## 11. Spike questions

1. **CEL Verifier without Inconclusive; cel-go vs cel-java?** No
   INCONCLUSIVE results. It is correct only with typed flattening plus
   schema enums (13/13), and spurious on `dyn` maps. cel-go and cel-java
   equivalence was not formally established. Our encoder models cel-go
   and is validated against the PDP.
2. **Combining encoding and the counterexample without `roles: ["*"]`?**
   Done, PDP-confirmed (section 5.4). Scopes and role policies are not
   encoded; lint excludes them.
3. **Column-level PII?** Natural as a `column` kind plus a PEP contract.
   Translates to an LF `pii` column-tag exclusion, with exhaustive I6.
4. **PlanResources for data cells filters?** Yes for rows (16/16
   equivalences proved). No for the table kind, because constant-map
   lookups survive in the residual; enumeration was used there.
5. **Parse and compile outside Go?** Parsing: yes (YAML, plus
   `Policy.schema.json` and `policy.proto`). Compile semantics must be
   re-implemented; this spike did it for the subset in Python. The Go
   binary serves as the oracle. This does not constrain open question
   #6.

**Does W1 rise to 3?** Yes.

## 12. Effort log

About 5 h of agent time:

| Step | Approx. |
|---|---|
| Reading | 20 min |
| Install | 15 min |
| Policies and runner | 25 min |
| Z3 encoder and cross-check | 60 min |
| Defects | 25 min |
| CEL Verifier | 30 min |
| Targets | 60 min |
| Audit and probes | 35 min |
| Write-up | 25 min |

About 2,200 lines of our own analysis and translation code, against 177
lines of policy YAML.

## 13. Risks

1. **Semantics come from Go code in a pre-1.0 project.** The strict-mode
   role-order surprise shows behaviour can be unexpected. Every Cerbos
   upgrade needs differential re-validation.
2. **Deny hole classes that tests miss:**
   - ALLOW from any role wins across roles.
   - An erroring DENY is skipped in the default lenient mode.
   - A principal-policy ALLOW overrides every DENY.
   - Needed in CI: lint, `strictEvaluation`, schema `reject`, and a
     solver gate.
3. **All the formal machinery would be ours, on a single-vendor base**
   (W4 = 1, W8 = 2).

Secondary risks:

- The table residual is not directly translatable.
- The AuthZEN path has interop defects.
- AgentCore decimal truncation must be bounded by the tool schema.

## 14. Open questions

- **AuthZEN:** what causes the numeric mismatch, and should Cerbos strip
  the `cerbos` property before schema validation?
- **AgentCore:** does the gateway truncate or reject numbers with more
  than 4 decimals? A live test is needed.
- **Rule-level provenance:** can it come from outputs or engine traces?
- **Scopes and role policies:** are they needed? If so, the encoder must
  model scope permissions.
- **Role-attribute binding:** should the IR bind roles to attribute
  bundles? With the binding, the single-role X1c counterexample
  disappears and the multi-role one remains.
- **Google:** compensating design #8(b) is not prototyped.

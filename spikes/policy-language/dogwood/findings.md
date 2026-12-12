# Findings: Cedar + Dogwood temporal rules

**Date:** 2026-12-12
**Tools:**
- dogwood-cli 1.2.1 (crates.io, 2026-12-03)
- Cedar CLI 4.15.0, with SymCC and cvc5 1.3.1

**Reproduce:** `./run.sh` (exit 0).
**Desk research:** [docs/research/dogwood.md](../../../docs/research/dogwood.md).

## Verdict

Cedar plus a **restricted Dogwood temporal profile** works as the source
language for agent-plane rules that depend on session history. These are
prerequisites, rate limits and budgets. The Dogwood additions fit the
toolchain:

- **Lowering.** Dogwood lowers to ordinary Cedar, and its own Lean proof
  shows the lowering is correct.
- **SymCC.** SymCC analyses the lowered policies unchanged, with every
  temporal condition as a free boolean. Properties proved this way hold
  for **every** history.
- **Fail-closed translation.** Targets without temporal support get a
  fail-closed translation, and SymCC proves that translation sound.

What the verifier **cannot** prove is the trace-level meaning of a
temporal rule, for example "no more than 3 refunds in 5 minutes". That
rests on three things:

1. Dogwood's Lean-specified evaluator.
2. Replay tests.
3. The session model. That model is weak: AgentCore session IDs are
   chosen by the caller.

## What was built

The policy is `policy/policies.dw`. It covers the agent plane of the
reference scenario, using AgentCore-shaped principals with JWT claims as
tags.

| Rule | Kind | Temporal |
|---|---|---|
| A1.lookup | permit | none |
| A2.refund.sales / .finance | permit, role and amount bound | **T1** `when temporal { formerly within 1h crm___lookup_customer::response{} }`: a prerequisite |
| A3.destructive | forbid | none |
| T2.refund.rate | forbid | `count` of refund *requests* within 5m > 3 |
| T3.refund.budget | forbid | `sum` of `amountCents` within 24h > 1,000,000 |

## Results

**Lowering.** `dogwood lower` produces plain Cedar and an augmented
schema. Each temporal block becomes a required `Bool` context slot, such
as `context.policy_1__temporal_0`. The output passes `cedar validate
--validation-mode strict`.

The slot names are **positional**, so inserting a rule renames every
later slot. Traceability (G3b) must therefore key on `@id`, not on slot
names.

**SymCC on the lowered policies.** All properties hold for any history.

| ID | Property | Result |
|---|---|---|
| D1 | No agent ever calls `delete_customer` (I4) | proved (`always-denies`) |
| D2 | Refund amounts stay within the role bounds (A2) | proved |
| D3 | Every allowed refund depends on the T1 prerequisite slot | proved, modulo history |
| D4 | Every allowed refund has the T2 and T3 slots false | proved, modulo history |

**Fail-closed translation for targets without temporal support.** This
applies to Lake Formation, Google, Keto, and Cedar-only AgentCore. Each
slot is replaced by the constant that makes the target stricter.

| Folding | target ⇒ source (SymCC, any history) |
|---|---|
| permit slot = false, forbid slot = true | **proved** (sound) |
| permit slot = true, forbid slot = false | **refuted** (a counterexample is produced) |

The sound folding denies every refund, which SymCC proves. That outcome
is a **completeness gap** and goes into the untranslatable report.

**Replay** with the Dogwood reference evaluator gives 29/29 verdicts as
expected (`results/replay.json`). Each trace file models one session.

| Trace | Shows |
|---|---|
| `t1_prerequisite` | A refund with no lookup is denied, allowed 10 s after a lookup, and denied again after more than 1 h |
| `t2_rate` | The 4th attempt within 5 minutes is denied. Once the window slides, refunds are allowed again |
| **`t2_rate_new_session`** | **The same user opens a new session and refunds again: the rate limit is bypassed.** The caller chooses the session ID |
| `t3_budget` | A total of exactly 1,000,000 cents is allowed. The next cent is denied |
| `t3_budget_negative` | A denied **negative** refund does not offset the budget: 600,000 + (−1,000,000 denied) + 1,000,000 is denied |
| `t2_denied_attempts_count` | **Denied** attempts count toward the rate limit, because `::request` events include denials |
| `a3_delete` | Delete is always denied |

## Hazards found

1. **`tp(t)` scoping is silent (defect TP1).**
   - `formerly within 5m X::request{} && tp(t)` parses as
     `(formerly X) && tp(t)`.
   - That version validates, lowers to the **same** free slot, and is
     invisible to SymCC. Yet the rate limit trips on the 6th attempt
     instead of the 4th.
   - Replay catches it, and so does the new lint rule `DW-TP-1`. The
     correct form, which matches the AWS docs, is
     `formerly within 5m (X::request{} && tp(t))`.
2. **History-monotone forbids are reset-sensitive.**
   - T2 and T3 can be lifted by starting a new session (lint
     `DW-SESSION-1`).
   - A history-monotone *permit* prerequisite such as T1 only loses
     access on reset, so it fails closed (`DW-SESSION-0`).
   - Rate and budget caps therefore count as defence in depth, not
     access control, unless the session ID is assigned by the server.
3. **Aggregates over `::request` include denied requests.**
   - `sum` over refund requests also sums requests that A2 denied. A
     denied negative amount would lower the total and let a later
     refund exceed the cap (600,000, then −1,000,000 denied, then
     1,000,000 is allowed although the allowed refunds total 1,600,000).
   - T3 therefore filters `amt >= 0` inside `formerly`; the
     `t3_budget_negative` trace is the regression. Any `sum` rule must
     filter, inside the operator, every value that the permits reject.
4. **`dogwood replay` traces cannot carry entity tags.** Replay therefore
   runs on a mechanically rewritten variant, which maps tag `role` to an
   optional attribute. Lowering and SymCC use the real source.
5. **Version skew.** Dogwood 1.2.1 pins `cedar-policy = 4.14.0`, while
   our toolchain uses 4.15.0. The lowered output validated under 4.15.
6. **Numbers.** `sum` needs `Long`. AgentCore maps JSON numbers to
   `decimal`, which is the cross-cutting issue in `authztools-hl5`.
   Amounts should be modelled in integer cents.

## Consequences for the tool

- **Source language.** Cedar, plus Dogwood `when temporal { … }` in
  agent-plane rules only. Restrictions:
  - Allowed: `formerly`, `since`, and `count`/`sum` with `tp(t)` scoped
    inside the operator.
  - Not allowed: `unless temporal` or negated temporal blocks (lint
    `DW-POL-1`).
  - Not allowed: `previous`, because AgentCore support is unconfirmed.
  - Quotas: at most 3 operators per policy, at most 20 temporal
    policies per engine, and windows of at most 24h.
- **Excluded from the source:** guardrail blocks (non-deterministic) and
  AgentCore output effects (`redactOutput` and the others), which are
  not part of the Dogwood reference language.
- **Verifier.** Lower the policy, then run SymCC with the slots free.
  Report each such property as *proved modulo history*. Add a replay
  suite as the *tested* level for trace properties. A bounded-trace SMT
  encoding is future work.
- **Translator.**
  - AgentCore gets the Dogwood text as is (`PolicyDefinition.policy`).
    That needs CloudFormation, because Terraform cannot express it.
  - Every other target gets the proved fail-closed folding and an
    untranslatable-report entry per temporal leaf.

## Scores (input to the ADR revision)

These change no scores for Cedar's existing criteria. For the new
temporal criterion, Cedar + Dogwood gets **3/5**:

- **For:**
  - the lowering is proved in Lean;
  - SymCC works on the lowered output;
  - a reference evaluator exists for replay.
- **Against:**
  - trace properties are not provable with available tooling;
  - the project is AWS-owned, about 2 months old, and outside both the
    cedar-policy org and CNCF;
  - its README says the interpreter is "not intended for production
    use".

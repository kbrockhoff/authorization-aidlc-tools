# Findings: Zanzibar-style ReBAC in Cedar, and Ory Keto as a target

**Date:** 2026-12-12
**Tools:** Cedar CLI 4.15.0 (SymCC, cvc5 1.3.1) and Ory Keto v26.2.0 (release binary, `dsn: memory`).
**Reproduce:** `./run.sh` (exit 0).
**Desk research:** [docs/research/ory-keto.md](../../../docs/research/ory-keto.md).

## Verdict

- **Cedar can express Zanzibar-style ReBAC.** It needs a defined encoding,
  and one construct is restricted (Q1).
- **Cedar → Keto translation is feasible and can be checked for soundness.**
  The translatable fragment is the relationship part. Attribute and context
  conditions go through materialisation or fail-closed folding, and every
  one of them is reported.
- **Keto has two hazards that the translator and verifier must own.** Both
  were observed on the real server:
  - The default depth limit silently denies legitimate access.
  - Depth exhaustion under negation **fails open**.

## Q1. Can Cedar express Zanzibar ReBAC?

The scenario is Drive-style: nested groups, a folder tree, documents,
owner ⇒ editor ⇒ viewer, a public wildcard, a ban list, and a contractor
ABAC exception. It is in `policy/` and `scripts/gen_entities.py`.

| Zanzibar construct | Cedar encoding used | Where the rule lives |
|---|---|---|
| `object#relation` userset | a `Userset` entity, such as `Userset::"Document:spec#viewer"`, held in a resource attribute | schema |
| Tuple `obj#rel@user` | `User in Userset` (hierarchy edge) | data |
| Subject set `obj#rel@group#members` | `Group in Userset` | data |
| Nested groups | `Group in Group`, transitive | data, with native recursion |
| Union | `\|\|`, or several permits | policy |
| Intersection | `&&` (R4.delete) | policy |
| Exclusion | `forbid` (R7.banned) | policy |
| Computed userset (owner ⇒ editor ⇒ viewer) | disjunction in R1 and R2 | policy |
| Tuple-to-userset, one hop | attribute path `principal in resource.folder.editor` | policy |
| Tuple-to-userset, recursive (folder inheritance) | `Userset in Userset` edges generated from the parent relation | **data** (the derivation rule lives in the IR, not in Cedar text) |
| Wildcard `user:*` | attribute condition `resource.classification == "public"` | policy |
| Caveats / conditions | native ABAC (R8 contractor, R5 `context.mfa`) | policy |

**Limitation.** Cedar recurses only through the single unlabelled `in`
hierarchy, and hierarchy closure is a union. So a *recursive* rewrite that
contains intersection or exclusion cannot be written exactly in Cedar. An
example is Keto's `view = (viewer || parents.traverse(view)) && !banned`,
where a ban on a folder blocks inheritance below it. This affects only
*importing* such a Zanzibar model into Cedar, not Cedar → Keto. In our
encoding a ban applies to its own object only (case `mallory view
Folder::drafts` → allow). The same limit is reported independently in the
OOPSLA 2024 Cedar paper's encoding of the OpenFGA gdrive model (see the
research doc).

**Evidence:**
- **Expected decisions:** 23/23 match the real evaluator
  (`results/cases.json`). Cases cover recursive inheritance four levels
  deep, intersection, exclusion through a 6-deep nested deny-list group,
  the wildcard, ABAC over ReBAC, and a context condition.
- **Invariants:** all proved by SymCC for **all** schema-conforming
  entity stores, that is, every acyclic relationship graph and every
  attribute value. Total solver time is under 0.5 s. Details in
  `results/invariants.json`.

| ID | Property | Result |
|---|---|---|
| RB1 | A banned principal gets no action (exclusion) | proved |
| RB2 | Contractors never touch confidential objects, whatever their relationships | proved |
| RB3 | delete ⇒ owner ∧ editor of the folder (intersection, TTU) | proved |
| RB4 | purge ⇒ MFA ∧ owner | proved |
| RB5 | Every editor can view (computed-userset monotonicity, proved by relabelling actions) | proved |
| RB6 | Only owners share | proved |
| RB7 | No view without a relationship or a public object | proved |

- **Source defects:**
  - **S1** (ban rule deleted): RB1 is refuted. SymCC synthesises a
    counterexample graph where the user is in the `banned` userset and
    the `owner` userset.
  - **S2** (intersection written as union): RB3 is refuted.

## Q2. Translation to Keto

**Mapping** (`targets/keto/translate.py`, which reads the Cedar JSON EST):

| Cedar | Keto |
|---|---|
| Entity type `Folder` / `Document` / `Group` / `User` | OPL namespace |
| `principal in resource.r` | `this.related.r.includes(ctx.subject)` |
| `principal in resource.a.r` | `this.related.a.traverse((x) => x.related.r.includes(ctx.subject))` |
| `User` / `Group` / `Userset in Userset` edges | tuples with a subject ID or a subject set |
| Permits ∨, forbids ∧¬ | `permits.<action> = (p1 \|\| p2 …) && !(f1 \|\| f2 …)` |
| Entity-attribute condition (no `context`) | **materialised** into a relation (`m_r6_public_0`, `m_r8_contractor_0`) for the snapshot, using the real Cedar evaluator |
| `context.*` condition | **untranslatable**. Folded to the constant that makes the target stricter (permit leaf → false, forbid leaf → true) and reported |

**Generated artifacts:** `targets/keto/out/`.

**I6 soundness. Two independent checks, and both pass:**

1. **Proof (all relationship graphs).** The translator renders the same
   IR back into Cedar (`keto_model.cedar`). It adds the materialisation
   assumptions as forbid guards (`keto_model_plus_assumptions.cedar`).
   SymCC then proves *model ∧ assumptions ⇒ source* for every request
   environment. The assumptions are checked exhaustively on the snapshot
   with the real Cedar evaluator.
   - **Trust base:** that OPL `includes` over subject sets equals Cedar
     `in`, ignoring depth limits.
2. **Exhaustive, against the real engines.** A real Keto server is loaded
   with the generated OPL and tuples. All 288 requests in the snapshot
   are checked against Cedar (users × objects × actions, with purge run
   under MFA true and false).
   - **0 soundness violations.**
   - **7 completeness gaps**, all of them the reported untranslatable
     `R5.purge` (MFA).

**Translator defects:** both checks are needed.

| Defect | SymCC I6 proof | Real-Keto diff |
|---|---|---|
| K1: forbid R7 dropped | refuted | 3 holes |
| K2: attribute forbid dropped (wrong polarity) | refuted | 3 holes |
| K3: context leaf folded to `true` (wrong polarity) | refuted | 7 holes |
| **K4: negated relation kept as nested subject sets, Keto at default depth 5** | **proved (cannot see it)** | **1 hole: `mallory view Document:notes`** |
| K5: correct translation, Keto at default depth 5 | proved | 0 holes, 58 gaps |

K4 shows why the live differential check cannot be dropped. The model
assumes unbounded depth, but the real engine does not have it.

## Q3. Keto behaviours observed (v26.2.0)

1. **Depth cost.** It was measured with `max-depth` sweeps (see
   [docs/research/ory-keto.md](../../../docs/research/ory-keto.md) §3).
   K5 in `results/keto_mutants.json` reproduces the effect. A direct grant
   checked through an OPL permit needs depth 3. Each subject-set or
   `traverse` hop adds 2.
   - The default `limit.max_read_depth` is **5**.
   - A per-request `max-depth` can only lower it.

   So any access path deeper than one group hop is **silently denied** at
   defaults. In K5 that is 51 of the 86 translatable allowed requests: 58
   gaps, minus the 7 untranslatable purge requests. The translator computes
   the required depth from the longest subject-set chain (here 8, giving
   22) and writes it to `keto.yml`.
2. **Depth exhaustion under `!` fails open.** In the test, user `mallory`
   is a direct viewer and is banned through a 6-deep nested group. Keto
   returns `allowed: true` for `view` at `max-depth` 3–6, which includes
   the default of 5. It returns `false` from depth 8.
   - The research agent's reading of Keto *master* suggests "unknown"
     stays unknown under negation and so denies. That is **not** what
     the released v26.2.0 binary does.
   - **Mitigations, all implemented:**
     - (a) relations used under negation are **flattened** to direct user
       tuples, so their depth is constant;
     - (b) the computed `max_read_depth`;
     - (c) the exhaustive live diff in CI.
3. **OPL has no boolean literals.** `=> false` is a parse error. An
   always-false permit must be omitted, and a check on it then denies.
4. **A bad OPL file does not stop the server.** `keto serve` reports
   ready and logs the parse error. Every check then fails with 404
   "Unknown namespace". The apply pipeline must verify that the
   namespaces loaded.
5. **Strict mode is required.** Without it, tuples written directly
   against a permit name are honoured. The generated config sets
   `namespaces.experimental_strict_mode: true`.
6. **Other gaps:** there is no wildcard subject, no caveats or context,
   and no snaptokens/zookies (consistency is "latest"). The write API has
   no built-in authorization.

## Consequences for the tool

- **IR:** ReBAC needs three additions:
  - userset entities, as first-class relations;
  - declared *derivation rules* for recursive tuple-to-userset, so the
    edges are generated, not hand-written;
  - polarity tracking per leaf.
- **Lint:**
  - Reject cyclic relationship data, which both SymCC and Keto
    traversal assume away.
  - Flag recursive rewrites that need exclusion or intersection.
  - Flag forbids whose conditions are attribute-based. Materialising them
    is snapshot-bound, and a stale materialisation **fails open**.
- **New hole classes for intent §8:** default-depth silent deny;
  fail-open negation under depth exhaustion; non-strict mode; OPL parse
  failure at startup; stale materialised forbids; tuples written outside
  the tool (drift); an unauthenticated write API.
- **Assurance level for the Keto target:** proof on the model, plus
  exhaustive on the snapshot against the live engine. Relationship data
  changes at runtime, so drift detection (G7) must re-run the diff, or at
  least re-check flattened and materialised relations, whenever tuples
  change.

## Scores (for the ADR's new W2d criterion, Cedar only)

**W2d translation fit to Ory Keto: 4/5.**
- **For:** the relationship fragment maps one-to-one, soundness is proved
  plus exhaustively tested, and defects are caught.
- **Against:** attribute conditions need materialisation, context rules
  are untranslatable, and the depth hazards need engineering.

# Research: Ory Keto as a translation target, and Zanzibar ReBAC in Cedar

Desk research for [ADR-0001](../adr/0001-source-policy-language.md)
revision 1. Status as of 2026-12-12.

Unless a statement is marked **UNVERIFIED** or **OBSERVED**, it is taken
from the cited source.
- **OBSERVED** means we measured it on the Keto v26.2.0 release binary in
  [spikes/policy-language/rebac-keto](../../spikes/policy-language/rebac-keto/findings.md).
- Prefixes: `M` = `https://github.com/ory/keto/blob/master/`, `T` = `https://github.com/ory/keto/blob/v26.2.0/`.

## 1. Project state

| Item | Finding | Source |
|---|---|---|
| Latest release | **v26.2.0**, 2026-03-20 (previous releases v25.4.0 on 2025-11-07 and v0.14.0 on 2025-03-06) | https://github.com/ory/keto/releases |
| License | Apache-2.0. The repo is active (last push 2026-09-04) | GitHub API |
| Versioning | Calendar versions YY.Q.B. OSS ships only `.0` builds. Patches and "enterprise features between OSS releases" go to Ory Enterprise License (OEL) customers | https://www.ory.com/blog/ory-oss-v25-4-0-new-release-announcement-versioning-scheme |
| Governance | Ory Corp, no foundation. The README describes the OSS build as suitable for "unimportant workloads without SLAs" | `M`README.md |
| Hosted | Ory Network "Ory Permissions" is API-compatible and powered by Keto | `M`README.md |
| Docs ahead of OSS | The docs describe a strict-mode 422 for unanswerable checks. That exists on master but **not** in v26.2.0 | https://www.ory.com/docs/keto/concepts/api-overview ; `M`internal/check/engine.go vs `T`internal/check/engine.go |

## 2. Model

- **Tuples.** A tuple is `namespace:object#relation@subject`. The subject
  is either a subject ID or a subject set `ns:obj#rel`.
  - Tuples have **no** attributes, caveats or conditions.
  - There is no wildcard subject: none was found in the source, and no
    doc mentions one.
  - Source: `M`proto/ory/keto/relation_tuples/v1alpha2/relation_tuples.proto.
- **OPL (Ory Permission Language).** A TypeScript subset. Sources:
  `M`contrib/namespace-type-lib/index.d.ts, `M`schema/parser.go,
  https://www.ory.com/docs/keto/reference/ory-permission-language.
  - **Leaves:**
    - `this.related.r.includes(ctx.subject)`
    - `this.permits.p(ctx)`
    - `this.related.r.traverse(x => x.related.s.includes(ctx.subject) | x.permits.p(ctx))`

    A `traverse` body must be exactly one leaf.
  - **Operators:** `||`, `&&`, `!` (`InvertResult`, available since
    v0.10.0-alpha.0) and parentheses.
  - **Not supported:** arithmetic, attributes, context fields, and
    **boolean literals** (OBSERVED: `=> false` is a parse error).
  - **Context:** `Context` has only `subject`.
- **Coverage of Zanzibar's userset rewrites.** Union, intersection,
  exclusion (`!`, more general than Zanzibar's binary exclusion),
  computed_userset and tuple_to_userset are all covered.
  - **Missing:** zookies (the `snaptoken` field "has no effect") and
    rewrite-aware reverse lookup. The List API matches tuples only.
    Source: `M`proto/.../check_service.proto.
  - **UNVERIFIED:** whether Keto has a Leopard-style index.

## 3. Check semantics that matter for soundness

| Item | Finding | Source |
|---|---|---|
| Depth limit | `limit.max_read_depth` defaults to **5** (allowed range 1–65535). A per-request `max-depth` can only lower it. `max_read_width` defaults to 100 | `T`embedx/config.schema.json |
| Depth cost | **OBSERVED:** a direct grant through an OPL permit needs depth 3. Each subject-set or `traverse` hop adds 2. At default settings, a path with two group hops is silently denied | spike |
| Exhausted depth | `MembershipUnknown`, which v26.2.0 returns as `allowed=false` with **no error**. Master adds a strict-mode 422 (`max_depth_exceeded`) | `T`/`M` internal/check/engine.go |
| **Exhausted depth under `!`** | **OBSERVED, v26.2.0: fails OPEN.** A user banned through a 6-deep group chain is *allowed* at depth 3–6, which includes the default 5. Reading the master source suggests Unknown should stay Unknown under negation (Kleene logic: `M`internal/check/step/invert.go). Either master differs, or the released binary does not behave that way. Rely on what we observed | spike, `probe3` |
| Cycles | Subject-set expansion skips nodes it has already visited. Cyclic `permits` recursion is cut off after 1000 steps, and master returns 422 | `M`internal/check/step/expand.go, `M`internal/check/step/call_limit.go |
| Strict mode | `namespaces.experimental_strict_mode` (v26.2.0). When it is off, tuples written directly on a **permit name** are honoured and undeclared subject sets are expanded. This mode is **required** for soundness | `T`embedx/config.schema.json |
| Bad OPL at startup | **OBSERVED:** `keto serve` logs the parse error and still reports ready. Every check then fails with 404 "Unknown namespace" | spike |
| Write API | No built-in authentication or authorization. The docs say not to expose it publicly and to run it behind a gateway | https://www.ory.com/docs/keto/guides/production |
| APIs | `POST /relation-tuples/check/openapi` returns 200 `{allowed}`; `/relation-tuples/check` returns 403 when denied. Also `/relation-tuples/batch/check`, `/relation-tuples/expand`, and `PUT/PATCH /admin/relation-tuples` | `M`internal/check/handler.go |
| Running locally | Release binaries (macOS and Linux, SQLite build), `dsn: memory`. `go install` likely fails because of `replace` directives in `go.mod` (**UNVERIFIED**; we used the binary) | release assets; `M`go.mod |

## 4. Cedar and Zanzibar ReBAC

- **Cedar's guidance.** Relationships are modelled as resource
  attributes (`principal in resource.owners`) and as the entity hierarchy.
  `in` is transitive and reflexive, and when applied to a set it means
  "in any element". Sources: https://docs.cedarpolicy.com/overview/patterns.html,
  https://docs.cedarpolicy.com/policies/syntax-operators.html.
- **OOPSLA 2024 Cedar paper** (https://arxiv.org/abs/2403.04651, §2 and
  App. A). It encodes the OpenFGA gdrive and github models in Cedar.
  - It uses relation-as-entity (`View in [View]`) and
    `Document in [Folder, View]`.
  - The application materialises the hierarchy edges. The spike uses the
    same pattern.
- **Expressiveness limit.** The only recursion is the single `in`
  relation, so a recursive tuple-to-userset into a non-monotone
  permission (one using `&&` or `!`) cannot be written exactly. Monotone,
  union-only recursion can.
- **SymCC covers this fragment.** It handles `in` on entities and entity
  sets, `contains*`, and tags. The hierarchy is modelled as the
  transitive closure of a DAG, grounded on the footprint of the
  expression, and the analysis stays decidable. Results hold for **all
  acyclic, schema-conforming entity stores**. Sources:
  https://github.com/cedar-policy/cedar-spec/blob/main/cedar-lean/Cedar/SymCC/Enforcer.lean
  and paper §4.3, Thm 4.6.
- **Prior art.** We found no Cedar↔Zanzibar, Keto, OpenFGA or SpiceDB
  translator. The closest is a side-by-side comparison,
  https://github.com/openfga/openfga-cedar-comparison. We also found no
  paper on SMT analysis of Zanzibar models (**UNVERIFIED** absence).

## 5. Implications (confirmed by the spike)

- **Translatable fragment:** relationship tests
  (`principal in resource.r`, one-hop `principal in resource.a.r`)
  combined with `||`, `&&`, `!`, and forbids over relationships.
- **Materialisable for a snapshot:** entity-attribute tests, such as a
  public flag or a contractor-and-confidential condition.
  - A materialised **permit** fails closed when it goes stale.
  - A materialised **forbid** fails **open** when it goes stale.
- **Untranslatable** (fold to the stricter constant and report):
  `context.*`, numeric bounds on request data, extension types, temporal
  (Dogwood), and tags.
- **Soundness evidence:**
  - SymCC proves the model, that is, the OPL rendered back into Cedar.
  - An exhaustive differential check runs against a live Keto. It
    catches what the model cannot: depth limits, and fail-open
    negation.

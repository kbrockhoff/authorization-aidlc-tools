# Intent: Verifiable Fine-Grained Authorization as Code

**Status:** Draft
**Date:** 2026-12-11
**Owner:** Kevin Brockhoff

## 1. Problem

Fine-grained authorization (FGA) for data platforms is usually defined
directly in each platform's native, proprietary mechanism: Lake Formation
grants and LF-Tags, IAM policies, database GRANTs, warehouse row-access
policies. This causes recurring problems:

- **No single source of truth.** The intended policy ("analysts in the EU
  may read non-PII columns of EU customer data") lives in tickets, wikis, and
  people's heads. What is deployed is a scattered set of grants that nobody can
  read as a whole.
- **Access holes go unnoticed.** Overlapping grants, overly broad
  wildcards, default settings that bypass fine-grained controls (for example
  `IAMAllowedPrincipals` in Lake Formation), and IAM permissions that reach
  the underlying S3 data directly all grant access that no one intended.
  These gaps are usually found during an audit or an incident.
- **No review or test discipline.** Authorization changes are made in a
  console or by ad hoc scripts. They are not linted, unit-tested, or diffed
  semantically ("who gains or loses access?") before deployment.
- **Lock-in.** Policy written for one platform cannot be reused on another,
  so every new data store means writing the policy again.

AI coding agents make this worse as well as better. They can generate
authorization configuration quickly, but without a formal definition and a
verifier, nothing checks that what they generate is correct.

## 2. Vision

Authorization is **defined once** in an industry-standard, vendor-neutral
policy language. Tooling then:

1. **Lints** the definition for style, structure, and known anti-patterns.
2. **Verifies** it is correct and complete, and proves that no principal can
   reach any resource or action the policy does not explicitly allow.
3. **Translates** it into platform-specific configuration, starting with
   AWS Lake Formation (LF-Tags, LF-Tag expressions/ABAC grants, data cells
   filters) and the IAM roles that act as principals.
4. **Checks equivalence and drift.** It confirms that the generated (and
   deployed) configuration grants exactly what the source policy allows,
   with nothing extra.

Humans and AI agents both use the same workflow: write the policy, run the
checks, review a human-readable access diff, then apply.

## 3. Users

| Persona | Need |
|---|---|
| Data platform engineer | Generate and deploy Lake Formation and IAM config from policy, without hand-written grants |
| Security / governance reviewer | Read the policy, see an access diff for each change, trust that there are no holes |
| Data owner / steward | Classify data (tags) and state who may access it in business terms |
| Auditor | Show, at a point in time, who can access what and why, traced back to source policy |
| AI coding agent | Make policy edits, then use lint/verify output as tight feedback before proposing a change |

## 4. Goals

- **G1 – Standard source format.** Policies are written in an
  industry-standard ABAC language, so they outlive any single tool or platform.
- **G2 – Lint.** Fast, deterministic checks with clear, located
  diagnostics. Usable in editors, pre-commit hooks, and CI.
- **G3 – Verify, with no access holes.** Formal or exhaustive analysis that
  reports, at minimum:
  - unreachable and redundant rules, and allow/deny conflicts
  - resources with no governing policy (gaps in coverage)
  - access granted by wildcards or attribute values the author did not expect
  - violations of declared invariants, such as "PII columns are never readable
    by role X" or "no principal outside the org can read prod"
  - privilege escalation paths, such as grant-with-grant-option chains or
    the ability to change tags or policy
- **G4 – Translate to AWS Lake Formation and IAM.** Generate:
  - LF-Tag keys/values and tag assignments for databases, tables, and columns
  - LF-Tag expression grants (and principal-attribute ABAC grants where
    Lake Formation supports them) to IAM roles
  - data cells filters for row-level conditions and column-level conditions
    that cannot be expressed with tags
  - IAM roles and trust/permission policies that are scoped so they **cannot
    bypass** Lake Formation (no direct S3 data access to registered locations,
    and only the minimum `lakeformation:GetDataAccess` / Glue permissions)
  - output as IaC (Terraform and/or CloudFormation/CDK) **and** as a
    plain JSON plan, for review and testing
- **G5 – Translation is sound.** For every generated artifact, the tool
  proves or exhaustively checks that the effective permissions are a
  **subset** of what the source policy allows (soundness). It also reports
  any allowed access that could not be expressed on the target
  (completeness gaps). It never fails open.
- **G6 – Access diff.** For any change, show who gains or loses which
  actions on which resources, in human-readable form.
- **G7 – Drift detection.** Read the live Lake Formation and IAM state from
  an account and report differences from the generated configuration,
  including grants made outside the tool.
- **G8 – Pluggable targets.** The translator architecture lets more
  targets be added later (for example Redshift, Snowflake, Databricks Unity
  Catalog, OpenSearch, or application PDPs via AuthZEN) without changing
  the source policy.

## 5. Non-Goals (MVP)

- A runtime policy decision point (PDP) or enforcement point. The platform
  enforces; we compile to it.
- Identity lifecycle (creating users, IdP federation, SCIM). We take
  principals and their attributes as input.
- Automatic data classification or PII discovery. Tag values are inputs,
  though we may import them from Macie or Glue classifiers later.
- A GUI policy editor. CLI, files, and CI come first.
- Targets other than Lake Formation and IAM.

## 6. Source Policy Language

**Default choice: OASIS XACML 3.0 as the canonical model, authored in ALFA
(Abbreviated Language for Authorization) syntax.**

Reasons:
- XACML is the established, ratified standard for ABAC, with
  subject/resource/action/environment attributes, combining algorithms,
  and obligations.
- ALFA is far easier to read and write than XACML XML, and it maps 1:1 to
  XACML.
- Defined semantics make formal analysis possible.

Alternatives to decide on (see Open Questions):
- **Cedar.** Strong formal verification story (SMT-based analysis),
  AWS-aligned, and its syntax is easy to work with. However, it is not ratified
  by a standards body.
- **OpenID AuthZEN.** A standard for the PDP *API* (request/response), not a
  policy language. Useful later for runtime interop and as a test-request
  format, but not as the source format.
- **Zanzibar-style ReBAC (OpenFGA).** Good for relationship models, but a
  poor match for tag-based data lake governance.

The tool uses an **internal intermediate representation (IR)** so that the
choice of source language is a front-end decision. Verification and
translation run on the IR.

## 7. Key Concepts and Mapping to the First Target

| Source policy concept | Lake Formation / IAM realization |
|---|---|
| Resource attribute (e.g. `classification`, `domain`, `region`) | LF-Tag key and allowed values, assigned to database/table/column |
| Subject attribute / role | IAM role (principal); IAM principal tags where ABAC grants are used |
| Action (`read`, `describe`, `write`, `alter`, `drop`) | LF permissions (`SELECT`, `DESCRIBE`, `INSERT`, `DELETE`, `ALTER`, `DROP`, …) |
| Permit rule over attribute conjunction/disjunction | LF-Tag expression grant (AND across keys, OR within a key's values) |
| Row/column predicate | Data cells filter |
| Deny / exception | No native deny in LF. Compile by **narrowing** grants (tag refinement or filters). If narrowing cannot be expressed exactly, **fail compilation** |
| Administrative policy (who can grant, tag, or change policy) | LF data lake admins, `GRANTABLE` options, LF-Tag permissions, IAM policy on `lakeformation:*` / `glue:*` |

## 8. Hole Classes the Verifier Must Catch (Lake Formation / IAM)

At minimum, beyond the logic checks on the source policy:

1. `IAMAllowedPrincipals` / "Use only IAM access control" defaults still
   active on databases or tables in scope.
2. Hybrid access mode exposing a resource to IAM-only access.
3. IAM roles with S3 read/write on registered data locations, which
   bypasses LF.
4. `ALL` / `SUPER` grants, or grantable permissions not justified by policy.
5. Resources or columns that have **no** LF-Tag. These may fall outside
   expression grants, or may be caught by broad, catalog-level grants.
6. Tag inheritance surprises: a column inherits a table tag that grants more
   than intended.
7. Cross-account grants or RAM shares not declared in policy.
8. Principals able to change tag assignments or LF-Tag values, and so
   escalate their own access.
9. Grants that exist in the account but not in the generated plan (drift).

## 9. Workflow

```
policy/*.alfa ──► lint ──► compile to IR ──► verify (invariants, holes)
                                               │
                                               ▼
                                 translate ──► lakeformation plan (JSON)
                                               │        └─► IaC (Terraform/CFN)
                                               ▼
                      equivalence check (plan vs policy) ──► access diff
                                               │
                                               ▼
                                apply (via IaC) ──► drift check (live vs plan)
```

Every stage is a CLI subcommand. It exits non-zero on error and emits
machine-readable output (SARIF for lint/verify findings, JSON for plans
and diffs), so CI systems and AI agents can act on the results.

## 10. Success Criteria (MVP)

- A reference policy covering at least 3 data domains, 3 classification
  levels, column-level PII, and one row-level filter compiles to a Lake
  Formation and IAM configuration that deploys cleanly to a test account.
- The verifier detects every seeded defect in a test corpus that covers
  all of the hole classes in §8, plus logic conflicts and coverage gaps,
  with zero false negatives on that corpus.
- Equivalence check: for the reference policy, the effective access matrix
  (principal × resource × action, computed from the live account) matches
  the matrix the source policy allows exactly.
- Constructs that cannot be translated produce a clear error. They are
  never silently dropped and never widened.
- Lint plus verify on the reference policy runs in under 10 seconds locally.
- An AI agent given only the CLI and its diagnostics can fix a seeded
  policy defect without human help.

## 11. Constraints and Assumptions

- Lake Formation limits apply: number of LF-Tags per resource, values per
  tag, expression complexity, and data cells filter capabilities. The
  translator must know these limits and reject output that exceeds them.
- Principals are IAM roles (federated via IAM Identity Center or an
  external IdP). IAM users are out of scope.
- Glue Data Catalog is the metastore. Resources are known at compile time
  from a catalog snapshot or IaC inventory.
- The tool never needs write credentials. Apply goes through the user's
  existing IaC pipeline. Drift checks need read-only credentials.

## 12. Risks

| Risk | Mitigation |
|---|---|
| The source language is more expressive than LF (deny, arbitrary conditions, environment attributes) | Define a supported-subset profile per target. Lint warns when a construct falls outside it, and compilation fails instead of approximating |
| Formal verification of full XACML is intractable in general | Restrict to a decidable profile (finite attribute domains, no unbounded functions), or verify by exhaustive enumeration over the catalog snapshot |
| LF semantics are under-documented (inheritance, precedence of named vs tag grants) | Build an LF semantics model backed by integration tests against a real account. Treat any mismatch as a bug |
| The choice of standard proves wrong | IR decouples front end from verifier and translators |

## 13. Open Questions

1. **Source language:** XACML/ALFA (standards-ratified) or Cedar (better
   tooling and formal analysis, AWS-native)? Should both be supported as
   front ends to the IR?
2. **IaC output:** Terraform, CloudFormation/CDK, or both for the MVP?
3. **Lake Formation ABAC scope:** Use only LF-Tag expression grants to
   roles, or also principal-attribute (IAM tag) based grants? This depends
   on regional and feature availability.
4. **Verification engine:** SMT (e.g. Z3/cvc5) over the IR, or exhaustive
   matrix enumeration over a catalog snapshot, or both (SMT for policy
   logic, enumeration for target equivalence)?
5. **Invariants:** Declared in the same language (as test policies), or in
   a separate assertion format (e.g. YAML access tests: "role X can/cannot
   do Y on Z")?
6. **Implementation language** for the toolchain (Go, Rust, Python,
   Kotlin)?

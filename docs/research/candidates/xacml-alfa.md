# Candidate: XACML 3.0 + ALFA

Desk research for [ADR-0001](../../adr/0001-source-policy-language.md), checked
2026-12-11. All W-scores here are **preliminary** and will be replaced by spike
evidence. Claims marked *(unverified)* were not confirmed against a primary source.

## Summary

- **What.** XACML 3.0 is an XML policy language and evaluation model: Policy
  Sets, Policies, Rules, Targets, Conditions, combining algorithms,
  obligations and advice. ALFA is a compact DSL that compiles 1:1 to XACML
  XML. The spec is the
  [XACML 3.0 Plus Errata 01 OASIS Standard, 12 Jul 2017](https://docs.oasis-open.org/xacml/3.0/errata01/os/xacml-3.0-core-spec-errata01-os-complete.html).
  The original 3.0 OASIS Standard dates from Jan 2013 *(date unverified)*.
- **Governance.** OASIS XACML TC. It is **still active**: it
  [states XACML 3.0 Plus Errata 01 is the latest approved standard](https://www.oasis-open.org/committees/xacml)
  and has a successor in draft, **ACAL 1.0** (Attribute-Centric
  Authorization Language), CSD01 dated 18 Feb 2026. The drafts are
  [core](https://docs.oasis-open.org/xacml/acal/acal/core/v1.0/csd01/acal-core-v1.0-csd01.html),
  [JSON (JACAL)](https://docs.oasis-open.org/xacml/acal/jacal/core/v1.0/acal-core-json-v1.0.html)
  and [XML = "XACML 4.0"](https://docs.oasis-open.org/xacml/acal/xacml/core/v4.0/csd01/acal-core-xml-v4.0-csd01.html).
  The TC page shows a comment period on ACAL CSD02 open until 4 Jan 2027.
- **ALFA status: not a standard.** Axiomatics donated it to the XACML TC in
  2014, and a [v1.0 Working Draft (wd01, 2015)](https://www.oasis-open.org/committees/download.php/55228/alfa-for-xacml-v1.0-wd01.doc)
  was submitted. Axiomatics itself says it was
  ["not yet been voted on by the TC or approved as a Committee Draft"](https://axiomatics.com/blog/is-alfa-a-part-of-the-oasis-xacml-technical-committee-series-of-standards).
  ALFA 2.0 then went to the IETF as an individual draft
  ([draft-brossard-alfa-authz](https://datatracker.ietf.org/doc/draft-brossard-alfa-authz/)),
  which has **expired**. Its
  [BoF request was declined](https://datatracker.ietf.org/doc/bofreq-brossard-abbreviated-language-for-authorization-20/)
  (last updated 2025-09-26).
- **License.** The spec is free to read and was produced under OASIS IPR mode
  "RF on Limited Terms" ([status section](https://docs.oasis-open.org/xacml/3.0/errata01/os/xacml-3.0-core-spec-errata01-os-complete.html)).
  Evaluator licenses are listed under GATE-4.
- **Activity.** Shown in the table below. The GitHub figures come from the GitHub
  API, 2026-12-11.

| Project | License | Latest release | Notes |
|---|---|---|---|
| [authzforce/core](https://github.com/authzforce/core) (Java PDP) | Apache-2.0 | release-21.2.0, 2026-08-25 | 34 commits since 2025-12; one dominant maintainer (cdanger, 921 commits) |
| [authzforce/server](https://github.com/authzforce/server) | GPL-3.0 | release-12.1.0, 2026-08-25 | REST PDP/PAP |
| [authzforce/authzen](https://github.com/authzforce/authzen) | GPL-3.0 | release-0.2.0, 2025-03-24 | AuthZEN PDP backed by XACML |
| [wso2/balana](https://github.com/wso2/balana) (Java PDP) | Apache-2.0 | tag v1.2.29 | last commit 2025-10-08; 0 commits since 2025-12 |
| [att/xacml-3.0](https://github.com/att/xacml-3.0) | MIT | — | last push 2023-09 |
| [scsibug/a2x](https://github.com/scsibug/a2x) (Rust ALFA→XACML) | GPL-3.0 | — | 0 stars; sourcehut mirror |
| [Axiomatics ALFA VS Code ext.](https://axiomatics.github.io/alfa-vscode-doc) | **license unverified** (likely proprietary) | — | compiles `.alfa` to XACML in `src-gen`; needs Java |

## Gate assessment

**GATE-1: precise semantics. PASS.** The normative spec defines evaluation of
targets, conditions and rules, plus the extended Indeterminate values
(`Indeterminate{D,P,DP}`, §7.10 and App. C.1). The combining algorithms are
normative in Appendix C
([spec](https://docs.oasis-open.org/xacml/3.0/errata01/os/xacml-3.0-core-spec-errata01-os-complete.html)).
Independent formal semantics also exist:

- Ramli, Nielson & Nielson,
  [*XACML 3.0 in Answer Set Programming*](https://arxiv.org/pdf/1206.5327)
- [Formal validation of XACML 3.0 (2022)](https://www.ncbi.nlm.nih.gov/pmc/articles/PMC9026700/)

Caveat: missing-attribute and bag semantics are easy to encode wrongly. ALFA
has no independent semantics; it is defined by translation to XACML, so we
would verify the compiled XACML or a lint-restricted ALFA AST.

**GATE-2: expressive enough. PASS (with approximations).** Desk reasoning,
to be confirmed in the spike:

- *Ordered classification (P1, P5, P6).* XACML has no enum ordering. Either
  encode the levels as an integer `rank` (0/1/2), with the PIP or translator
  supplying ranks, or enumerate the allowed pairs. Record this as an
  approximation.
- *Set membership (P1, P4).* Use `string-is-in` / `any-of` over bags.
  `regions = ALL` becomes a sentinel value.
- *PII columns (P3).* Model each column as a resource with a `pii` attribute,
  so each column is its own request. Masking or column filters would come back
  as obligations, which are opaque to analysis unless modelled. Prefer the
  per-column decision form.
- *Rows (P4).* Make `row.region` a resource attribute in a per-row request.
  The verifier quantifies over it, and the translator extracts the predicate
  as an LF data cells filter row expression.
- *Deny overrides (P6, A3).* Use the `deny-overrides` combining algorithm at
  the root.
- *Default deny (P8, A4).* Put `deny-unless-permit` at the root. A tool added
  to `crm` later matches no permit, so it is denied.
- *Delegation ceiling (A0).* The user goes in the `access-subject` category and
  the agent in `intermediary-subject` (both standard XACML subject
  categories). A0 is then a verification invariant.
- *Amount bounds (A2).* Use a `double`/`integer` less-or-equal comparison. This
  is native.

ALFA sketch (syntax approximate; not compiled):

```alfa
policy root { apply denyUnlessPermit  /* P8, A4 */
  rule P6 { deny condition user.employment == "contractor" and resource.classRank == 2 }
  rule P1 { target clause action.id == "read" or action.id == "describe"
    permit condition stringIsIn(stringOneAndOnly(resource.domain), user.domains)
                     and resource.classRank <= user.clearanceRank }
  rule A2_sales { target clause tool.name == "crm.issue_refund" and (user.role == "sales_analyst_us" or user.role == "sales_analyst_eu")
    permit condition request.amount <= 500 }   // A2_fin: same with "finance_analyst", <= 10000
}  // the root really needs a policy set: deny-overrides over the deny rules, then deny-unless-permit
```

**GATE-3: analyzable fragment. PASS (provisional).** A lint-enforceable
fragment covers the scenario. It uses:

- single-valued attributes via `*-one-and-only`, or bounded string sets;
- `==`, `<=` and `is-in` over strings, integers and doubles;
- the standard combining algorithms;
- no `AttributeSelector`/XPath, no regex, no custom functions, and no
  higher-order bag functions beyond `any-of` against a constant.

That fragment lands in QF linear arithmetic plus finite string sets, and
Turkmen et al. encode exactly this to SMT, with a correctness proof
([POST 2015](https://link.springer.com/10.1007/978-3-662-46666-7_7);
[Computers & Security 66, 2017](https://dblp.dagstuhl.de/rec/journals/compsec/TurkmenHRZ17.html)).
The encoding has to model Indeterminate propagation and `MustBePresent`.
Lint should also forbid obligations or advice from affecting the decision.

**GATE-4: open. PASS.**

- The XACML spec is freely published by OASIS.
- AuthzForce Core is Apache-2.0, and Balana is Apache-2.0.
- No proprietary service is needed.
- ALFA: the WD and IETF draft texts are public, and an open compiler exists
  (a2x, GPL-3.0). The Axiomatics toolchain is optional, but its license is
  *(unverified)*.

## Preliminary evidence (weighted criteria)

**W1, formal analyzability. Proposed 4/5** (anchor 4: "formal semantics exists,
decidable fragment covers scenario, path documented in literature"). Evidence:

- **XACML-SMT / X2S** (Turkmen, den Hartog, Ranise, Zannone). It supports
  XACML v2 and v3 and handles non-Boolean attributes. It returns a model
  (counterexample) or a proof, and it supports refinement queries ("does
  policy 2 refine policy 1?") and change-impact analysis
  ([tool page](https://www.cs.rug.nl/~turkmen/XACML-SMT.php)). However, it is
  an experimental jar using Z3 4.4.1, last updated 2016, and no source
  release was found.
- **Margrave** (Fisler, Krishnamurthi et al., ICSE 2005). It does verification
  plus change-impact (semantic diff) for XACML, using MTBDDs
  ([paper](https://cs.brown.edu/~kfisler/Pubs/icse05.pdf)). It is XACML 1.0
  era, has weak numeric support, and the
  [repo](https://github.com/tnelson/Margrave) was last pushed in 2018.
- **FACPL.** An XACML-inspired language with formal semantics and SMT (Z3)
  analysis ([arXiv 1612.09339](https://arxiv.org/pdf/1612.09339);
  [repo](https://github.com/andreamargheri/FACPL), EPL-1.0, last pushed 2018).

Equivalence and subsumption reduce to refinement both ways, which these
encodings support. Not a 5, because no maintained analyzer exists. We would
re-implement the encoding (Go or Rust + Z3/cvc5) from published work.

**W4, standards and adoption.** XACML is ratified by OASIS and was widely
deployed in enterprise IAM. Momentum looks lower now, judged by AuthzForce
being the only actively released open PDP *(qualitative)*. ALFA itself is
unratified. Prelim **4** for XACML as the normative layer (ALFA alone: **1**).

**W5, tooling.** The JVM is strong for PDPs (AuthzForce; Kotlin can use it).
Elsewhere:

- **Go:** [infobloxopen/themis](https://github.com/infobloxopen/themis)
  (a XACML-inspired PDP; exact XACML conformance *unverified*).
- **Python:** client SDKs only
  ([authzforce/python-xacml-sdk](https://github.com/authzforce/python-xacml-sdk),
  last updated 2024).
- **Rust:** only the a2x compiler.
- **ALFA:** no open LSP or formatter. The Axiomatics VS Code extension has
  [testing support](https://axiomatics.github.io/alfa-vscode-doc/docs/alfa-vs-code/testing).

Prelim **2–3**.

**W8, community.** The OASIS TC is active (ACAL drafts in 2026). The PDP
ecosystem is thin: AuthzForce has essentially one maintainer, and Balana is
quiet. ALFA's future at the IETF is unclear (BoF declined). Prelim **3**.

**W9, interop.** The
[AuthZEN Authorization API 1.0 is Final](https://openid.net/authorization-api-1-0-final-specification-approved/)
(approved 2026-01-12, with Brossard of Axiomatics a co-editor). AuthzForce ships
an [AuthZEN PDP backed by XACML](https://github.com/authzforce/authzen). The
XACML JSON request profile maps naturally onto AuthZEN's
subject/resource/action/context *(unverified detail)*. There is no CEL
relation. Prelim **3**.

## Spike recommendation

**Shortlist: YES.** Reasons:

- It has the deepest published formal-analysis literature of any
  standards-body language. That includes SMT encodings with correctness
  proofs, refinement, and change-impact analysis.
- It covers the whole scenario natively, including numeric bounds and deny
  overrides.
- Open PDPs exist for differential testing against our solver encoding.

The weaknesses: ALFA is unstandardized with thin open tooling, and the
analysis tools are unmaintained, so we would write our own encoding.

Key questions for the spike:

1. **Which layer is the source?** Is it ALFA (authoring) with XACML or ACAL
   JSON as the normative IR, or ACAL/JACAL directly? ACAL is the TC's live
   successor, so check its maturity, and whether it simplifies Indeterminate
   handling.
2. **Can the lint fragment be stated precisely?** Encode GATE-3's fragment
   in Z3/cvc5 and prove P1–P8 and A0–A4 invariants, with counterexamples for
   the seeded defects. Measure solver time.
3. **Does the encoding match a real PDP?** Run it differentially against
   AuthzForce on generated requests, especially the Indeterminate and
   missing-attribute cases.
4. **How do ordered classification and per-row/per-column decisions turn into
   LF artefacts?** That is, LF-Tag expressions and data cells filters. Can the
   P6 deny be compiled into narrowed grants?
5. **Is there an open ALFA compiler fit for CI?** Check a2x's coverage of the
   ALFA features used, and the license of the Axiomatics extension.
6. **How readable is it?** XML diffs are poor for reviewers, so W6 depends on
   ALFA.

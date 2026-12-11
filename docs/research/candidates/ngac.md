# Candidate: NGAC (Next Generation Access Control)

Desk research for [ADR-0001](../../adr/0001-source-policy-language.md), checked
2026-12-11. All W-scores here are **preliminary**. Claims marked *(unverified)*
were not confirmed against a primary source.

## Summary

- **What.** NGAC is an attribute-based access control model built on a graph.
  The graph holds users, user attributes (UA), objects, object attributes
  (OA) and policy classes (PC), linked by:
  - **assignments** (containment);
  - **associations** (UA →access rights→ OA);
  - **prohibitions** (denies; conjunctive or disjunctive, with include/exclude
    attribute sets);
  - **obligations** (event-response rules that change the graph).

  A decision is computed by graph reachability. The privilege must hold in
  every policy class that contains the object. NIST frames it as an
  alternative to XACML
  ([NIST SP 800-178, Oct 2016](https://csrc.nist.gov/pubs/sp/800/178/final)).
- **Governance and standard.** The standard is ANSI/INCITS (committee CS1).
  The consolidated **INCITS 565-2020** was reaffirmed in 2025
  ([ANSI webstore](https://webstore.ansi.org/standards/incits/incits5652020r2025)).
  It supersedes INCITS 499 (Functional Architecture), 526 (GOADS) and related
  parts ([ANSI blog](https://blog.ansi.org/ansi/incits-526-2016-generic-operations-data-structures/)).
  The standard is **paywalled**: a reseller lists the 2020 edition at
  €92 ([standards.ie](https://shop.standards.ie/en-ie/standards/incits-565-2020-1185538_saig_iti_iti_2831238)).
  The ANSI price is *unverified*. Free NIST descriptions also exist:
  [NISTIR 7987 Rev. 1, *Policy Machine: Features, Architecture, and Specification* (Oct 2015)](https://csrc.nist.gov/News/2015/NIST-Announces-the-Release-of-NISTIR-7987-Revision)
  and SP 800-178.
- **Reference implementation.**
  [usnistgov/policy-machine-core](https://github.com/usnistgov/policy-machine-core)
  is Java, with Maven group `gov.nist.ngac.pm`.
  - *Releases:* 3.6.0 (2026-06-23); 4.0.1-rc.1 (2026-08-11, pre-release).
  - *Activity:* 39 commits since 2025-12; 3 main contributors.
  - *Policy language:* **PML**, a scripting language
    ([PML reference](https://github.com/usnistgov/policy-machine-core/blob/main/docs/pml.md)).
  - *Storage:* in-memory and Neo4j.
- **License.** The NIST software notice in the
  [LICENSE](https://github.com/usnistgov/policy-machine-core/blob/main/LICENSE)
  indicates CC BY 4.0 for the core. The Neo4j module is GPL-3.0.
- **Other implementations.**
  - [jtejido/ngac](https://github.com/jtejido/ngac): a Go port. It says "NOT
    FOR PROD", has no license file, and was last pushed 2026-07.
  - [PM-Master/Harmonia-1.6](https://github.com/PM-Master/Harmonia-1.6): legacy
    Java.

  No Python, Rust or Kotlin-native implementation was found (GitHub search,
  2026-12-11).

## Gate assessment

**GATE-1: precise semantics. PASS.** The core model is defined in set and
graph-theoretic terms:

- the decision function over assignment paths and associations;
- the multi-PC conjunction rule;
- prohibition subtraction.

Sources are NISTIR 7987r1 and the standard. The reference implementation
gives a second, executable definition. Caveat: obligation responses and PML
operations are procedural, and their semantics is "what the interpreter
does".

**GATE-2: expressive enough. UNCERTAIN (likely FAIL without approximation).**
NGAC has **no native comparison of attribute values**. Attributes are graph
containers, not typed values. Rule by rule:

- *P1 ordered classification.* Model it as an OA containment chain (`public ⊂
  upto_internal ⊂ upto_confidential`) in a "Classification" PC. Domain goes
  in a second PC, and multi-PC conjunction gives the AND. This is a good fit.
- *P2.* Add an OA `public_any` in the Domain PC, associated to all users.
- *P3.* Make columns objects and put PII columns in OA `pii_cols`, with a
  prohibition for users lacking `pii_access`. This works only if the catalog
  is materialized as a graph.
- *P4 rows.* Rows are not first-class. Partition each table into per-region
  OAs, enumerated from the catalog. This is an approximation; the row
  predicate is lost.
- *P5–P8.* P6 is a prohibition. P7 is natural, because admin rights are a
  separate access-right set. P8 is native: no association means no access.
- *A0.* Natural. A process acts for a user, and process prohibitions can only
  subtract from what the user has (semantics to confirm in PM 4.x).
- *A3, A4.* A4 is native: a newly added tool object with no association is
  denied. Caveat: if tools are auto-assigned to a broadly associated OA, they
  inherit access. A3 is a prohibition on OA `destructive_tools`.
- *A2 numeric bound: not native.* There are three options, all poor:
  - (a) The PEP discretizes `amount` into tier objects. The bound then lives
    outside the policy and outside verification.
  - (b) A PML `resourceop` with `if amount > 500 { check … }`. PML has
    `if`, `foreach` and `check` statements, but this exact pattern is
    *unverified*. It is procedural code, so analysis needs symbolic execution.
  - (c) Obligations.

PML sketch (syntax follows the PML reference; not executed):

```pml
create pc "Classification"   create oa "upto_conf" in ["Classification"]
create oa "upto_int" in ["upto_conf"]   create oa "public_data" in ["upto_int"]
associate "clr_confidential" to "upto_conf" with ["read","describe"]   // P1 (classification half)
associate "dom_sales" to "sales_data" with ["read","describe"]          // P1 (domain half, PC "Domain")
create disjunctive node prohibition "P6" deny "contractors" arset ["*"] include ["conf_data"]
// A2: no value comparison; e.g. resourceop issue_refund(string order, int64 amount) { if amount > 500 { check ["refund_high"] on ["refunds"] } }
```

**GATE-3: analyzable fragment. UNCERTAIN.** The static fragment is decidable,
because a fixed finite graph has a finitely computable privilege relation.
That fragment is assignments, associations and prohibitions with no
obligations and no custom operations. Over it, decisions and access review
run in linear time
([Mell et al. 2017](https://csrc.nist.gov/publications/detail/journal-article/2017/linear-time-algorithms-restrict-insider-access)).
But it does **not** cover A2 (parameter bounds), and covers P4 only by
partitioning. Lint could ban obligations and `adminop`/`routine`, but then A2
falls outside the language.

**GATE-4: open. UNCERTAIN (leans PASS).** The evaluator is openly licensed
(NIST, CC BY 4.0 core), and no service is needed. But the **normative spec
(INCITS 565) is not openly licensed**; it is sold. The free NISTIR 7987r1 and
SP 800-178 are descriptive, not the normative text. Whether "spec openly
licensed" is satisfied by NIST public-domain documents plus the reference
implementation is a judgment call for the ADR owner.

## Preliminary evidence (weighted criteria)

**W1, formal analyzability. Proposed 3/5** (anchor 3: partial formal tooling;
full proofs need significant new work).

- **For:** the static graph core is finite and decidable. Equivalence and
  subsumption of two static policies reduce to comparing computed privilege
  relations, and linear-time review algorithms exist (Mell et al.).
- **SMT work exists:**
  - Dubrovenski, Chen & Xu,
    [*SMT-Based Verification of NGAC Policies* (COMPSAC 2023)](https://ieeexplore.ieee.org/document/10197140).
  - A 2025 follow-up encoding obligation sequences in cvc5
    ([MDPI JCP 5(3):66](https://mdpi.com/2624-800X/5/3/66)).
  - Tool: [POMA](https://github.com/dianxiangxu/POMA). It is research code
    with no license, 2 stars, last pushed 2025-10, and does bounded checking
    of obligations.
  - Alloy modelling of NGAC
    ([thesis](https://api.mountainscholar.org/server/api/core/bitstreams/fb538704-45ee-4f1f-89e2-267fbf07fb00/content)).
- **Against:** none of this covers value or parameter conditions (A2), because
  NGAC lacks them. Counterexamples for the static core would be "path in
  graph" witnesses, which are easy, but there is no maintained analyzer.

**W4, standards and adoption.** Ratified by ANSI/INCITS (reaffirmed 2025),
with little production use visible (no major product found; *qualitative*).
Prelim **3**.

**W5, tooling.** Java reference implementation with a PML parser and
interpreter. Kotlin can use it via the JVM. There is no linter, formatter or
LSP. Go has only a non-production port; there is nothing for Python or Rust.
Prelim **2**.

**W8, community.** NIST-led, with a small team (3 main committers). INCITS
CS1 owns the standard. Releases are active in 2026. Prelim **2–3**.

**W9, interop.** No AuthZEN profile or adapter for NGAC was found
*(searched GitHub/web; absence unverified)*. There is no CEL relation. There
is no import or export to XACML/Cedar, but SP 800-178 compares the two models
conceptually. Prelim **1**.

## Spike recommendation

**Shortlist: NO** (at most a ≤½-day gate probe). Reasons:

- NGAC's graph model fits A0 (process acting for a user), A4 (default deny)
  and ordered classification (containment chains), and its static core is
  very analyzable.
- But GATE-2 is doubtful. It cannot state A2's `amount ≤ 500` / `≤ 10000` in
  policy, and rows need enumerated partitions.
- Fixing that pushes logic either into the PEP, where it is unverified, or
  into procedural PML, which takes it outside any decidable fragment.
- That undermines W1, the top-weighted criterion. Add the paywalled
  normative spec (GATE-4 doubt), thin non-Java tooling, and no AuthZEN or CEL
  interop.

If a probe is run, it must answer:

1. Can PM 4.x express A2 declaratively, and if not, is a `resourceop` with
   `if/check` acceptable and analyzable?
2. Does the ADR owner accept NISTIR 7987r1 plus the reference implementation
   as the "open spec" for GATE-4?
3. Can P4 row filters be derived back from region-partition OAs for LF data
   cells filters without losing the predicate?
4. Do process prohibitions in PM 4.x give an A0 ceiling that is provable from
   the graph alone?

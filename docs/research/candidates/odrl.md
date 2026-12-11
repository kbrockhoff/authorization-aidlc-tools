# Candidate: ODRL (Open Digital Rights Language) 2.2

Desk research for ADR-0001 (beads `authztools-n1f.3`). Status as of
2026-12-11. All scores are **preliminary**. Items marked
**UNVERIFIED** were not confirmed against a primary source.

## Summary

| Item | Finding | Source |
|---|---|---|
| What | An RDF/JSON-LD policy model of Permissions, Prohibitions and Duties (obligations), with Constraints (`leftOperand` `operator` `rightOperand`) and Logical Constraints (`or`, `xone`, `and`, `andSequence`). Extensible through Profiles | https://www.w3.org/TR/odrl-model/ |
| Governance | **W3C Recommendation**, Information Model 2.2 and Vocabulary & Expression 2.2, both dated **2018-02-15** (Permissions & Obligations Expression WG, now closed). Ongoing work happens in the **ODRL Community Group**, whose output is not normative | https://www.w3.org/TR/odrl-model/ ; https://www.w3.org/TR/odrl-vocab/ ; https://www.w3.org/groups/cg/odrl/ |
| License | W3C Document License and Royalty-Free Patent Policy. The licenses of individual evaluators vary or are unstated | https://www.w3.org/copyright/document-license/ ; https://w3c.github.io/odrl/landscape/ |
| Maturity | The spec has not changed since 2018. The CG formal-semantics draft is unfinished ("Pending to be written" sections) | https://w3c.github.io/odrl/formal-semantics |
| Activity | CG issues in 2025 and 2026 on formal semantics, the evaluation request and evaluator reports (#124, #130, #135, #150, #152) | https://www.w3.org/groups/cg/odrl/activity/2025/ ; https://www.w3.org/groups/cg/odrl/activity/2026/ |
| Adoption | Mainly **data-space usage control**: the Eclipse Dataspace Protocol uses ODRL for contract and usage policies in the control plane. It is not used as a runtime access-control PDP language | https://metrics.eclipse.org/projects/technology.dataspace-protocol-base/ ; https://arxiv.org/abs/2505.24742 |

## Gate assessment

### GATE-1 Precise semantics: **UNCERTAIN (leaning FAIL)**

- The normative spec defines evaluation in **prose** (allowed,
  disallowed, fulfilled, infringed). An "ODRL Evaluator" is described
  only informally. https://www.w3.org/TR/odrl-model/
- The CG's Formal Semantics document is an unfinished draft. It is
  written in prose with "iff" rules, and its conflict section is
  "Pending to be written". https://w3c.github.io/odrl/formal-semantics
- Academic formalizations do not agree with one another:
  - Pareti et al. (IJCKG 2025) define a query-answering semantics.
    They note that obligation semantics differ from Bonatti et al.,
    that inference rules are left unspecified because "the spec is
    unclear", and that the CG semantics was "still a draft as of
    August 2025". https://arxiv.org/abs/2509.05139 ;
    https://arxiv.org/html/2509.05139v1
  - OVAL (CEUR Vol-4348) is a separate evaluator effort.
    https://ceur-ws.org/Vol-4348/paper94.pdf
  - An older formal foundation exists: https://arxiv.org/abs/cs/0601085
- Encoding ODRL in a solver means **choosing one of several competing
  semantics**, which is the "guessing" this gate rules out.

### GATE-2 Expressive enough: **UNCERTAIN (custom Profile required)**

Reasoning against the reference scenario:

| Rule | Encoding | Problem |
|---|---|---|
| P1 | Permission whose `assignee` is a `PartyCollection` with `refinement`s on party attributes, plus constraints on the asset. Needs custom leftOperands (`domain`, `classification`, `clearance`) defined in a Profile | The core vocabulary has no subject or resource attribute operands. Comparing an attribute to an attribute (`domain ∈ principal.domains`) relies on `rightOperandReference`, whose evaluation is underspecified |
| Ordered classification | `lteq` on a numeric rank through a custom leftOperand | Order exists only if the Profile defines it |
| P3 | Asset = column (AssetCollection with `refinement pii eq true`) and a Prohibition | Workable |
| P4 | Constraint `region isAnyOf principal.regions` on a row asset | ODRL has no notion of row filters or residuals, so P4 has to be compiled outside the language |
| P6 | Prohibition with policy `conflict: prohibit` | **The default conflict value is `invalid`: the whole policy is void on any conflict.** Lint must force `prohibit` |
| A2 | Permission on action `invoke`, target `crm.issue_refund`, constraint `amount lteq 500` with `dataType xsd:decimal` | `amount` is a request parameter. The CG draft adds `requestParameter`, but it is not normative |
| A3, A4 | Prohibition on an AssetCollection refined by `destructive_hint`. Default deny | Pareti et al. use "prohibited by default", but the Recommendation does not fix an open or closed default. The CG draft adds a `Behaviour` setting with default `closed` |

Sketch (JSON-LD, abbreviated; `ex:` is a custom Profile):

```json
{"@type":"Set","profile":"ex:authz","conflict":"prohibit",
 "permission":[{"action":"read","target":{"@type":"AssetCollection","refinement":[{"leftOperand":"ex:classification","operator":"lteq","rightOperandReference":"ex:principalClearance"}]},
   "assignee":{"@type":"PartyCollection","refinement":[{"leftOperand":"ex:domains","operator":"isAnyOf","rightOperandReference":"ex:resourceDomain"}]}}],   // P1
 "prohibition":[{"action":"use","assignee":{"@type":"PartyCollection","refinement":[{"leftOperand":"ex:employment","operator":"eq","rightOperand":"contractor"}]},
   "target":{"@type":"AssetCollection","refinement":[{"leftOperand":"ex:classification","operator":"eq","rightOperand":2}]}}]}  // P6
// A2: permission action "ex:invoke", target "crm:issue_refund", constraint {"leftOperand":"ex:amount","operator":"lteq","rightOperand":{"@value":"500","@type":"xsd:decimal"}}
```

Nearly every term that carries meaning lives in a custom Profile. The
"standard" then contributes structure only.

### GATE-3 Analyzable fragment: **UNCERTAIN (leaning FAIL)**

- No SMT encoding or solver-based analyzer of ODRL was found.
  Evaluators such as FORCE (N3), ODRE, Polival (Rust/SPARQL),
  ODRL-Engine and OVAL evaluate **one request against a "state of the
  world"**. https://w3c.github.io/odrl/landscape/
- Pareti et al. define policy comparison (equivalent, more or less
  restrictive) as query containment, but **only for "ODRL Lite"** in
  a normal form. They give **no decidability or complexity results**
  and leave theory to future work. https://arxiv.org/html/2509.05139v1
- One could define a fragment (flat constraints, numeric and set
  operators, `conflict: prohibit`, closed world) that is clearly
  decidable as SMT over LIA and finite sets. However, **we would be
  writing both the semantics and the encoding.**

### GATE-4 Open: **PASS**

The W3C specs are royalty-free. Several evaluators are open source and
need no service. Licenses are mostly not stated on the landscape page,
so individual tools need checking (**UNVERIFIED**).
https://w3c.github.io/odrl/landscape/

## Preliminary weighted evidence

- **W1 = 2 (proposed).**
  - No maintained formal analyzer exists.
  - The only comparison result covers a sub-language (ODRL Lite) with
    no decidability result.
  - Practical analysis today means evaluating a finite state of the
    world (exhaustive or testing).
  - It would rise to 3 or 4 only if we adopt one paper's semantics and
    build the encoding ourselves.
- **W4: about 3.** Ratified (W3C Recommendation), but with little use
  for *access control*. Real adoption is in data-space contract and
  usage policies.
- **W5: about 1–2.**
  - **Python**: ODRE, ODRL-Engine, MOSAICrOWN.
  - **Java**: ODRE, odrl-pap (compiles ODRL to Rego).
  - **Rust**: Polival.
  - **Go**: none found.
  - **Kotlin**: via the Java tools.
  - Most tools are research-grade. Validation is SHACL-based
    (ODRL-shape). There is no formatter or LSP. Generic RDF tooling
    helps.
  - https://w3c.github.io/odrl/landscape/
- **W8: about 2.** The W3C WG is closed. The CG is volunteer-driven
  and largely academic. The spec has not been revised since 2018.
- **W9: about 2.**
  - No AuthZEN mapping was found. The CG "Evaluation Request" is a
    different shape.
  - No CEL relationship.
  - One converter exists: odrl-pap, from ODRL to OPA/Rego.
    https://github.com/wistefan/odrl-pap

## Spike recommendation: **Shortlist: NO**

Assessment:

- **Gates.** It fails or is borderline on GATE-1 and GATE-3. Formal
  semantics are an unfinished CG draft with competing academic
  versions, and no solver-based analyzer exists.
- **Fit.** It was designed for rights and **usage control** (duties,
  monitoring), not for an access-control PDP. Subject and resource
  attributes, tool parameters and row filters all need a custom
  Profile, so the standards-status benefit mostly disappears.
- **Defaults.** The default `conflict: invalid` and the unspecified
  open or closed default are traps for "no holes" verification.

Reopen it only if the ADR later weights standards status very
heavily. In that case the spike must answer these questions:

1. Which formal semantics would be adopted (Pareti et al., the CG
   draft or OVAL), and does it fix open or closed default and conflict
   handling?
2. Can a Profile define attribute-to-attribute comparison
   (`rightOperandReference`) with deterministic semantics?
3. Can the "ODRL Lite" comparison result be extended to the scenario
   fragment and encoded in SMT, with counterexamples?
4. Is any evaluator production-grade in Go, Rust or Kotlin?

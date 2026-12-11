---
status: proposed
date: 2026-12-11
decision-makers: Kevin Brockhoff
---

# ADR-0001: Source Policy Language

## Context and Problem Statement

The tooling described in [intent.md](../../intent.md) needs one policy
language as the reviewed source of truth for fine-grained authorization.
That language is linted, formally verified to have no access holes, and
translated to three initial targets:

1. AWS Lake Formation (LF-Tags, tag-expression grants, data cells
   filters) and IAM roles
2. Amazon Bedrock AgentCore Policy (Cedar) on AgentCore Gateway
3. Google Cloud Gemini Enterprise Agent Platform: IAM Unified Access
   Policies (CEL conditions) and authz policies on Agent Gateway

Which language should it be?

The choice drives the verifier design (intent G3, which prefers formal
proof), the shape of the generated audit report (G3b), and how much
translation work each target needs (G4–G5).

## Decision Drivers

The criteria come from the intent goals, and the weights were fixed
**before** any candidate was evaluated. Every score must cite evidence:
a source document or a spike artifact under `spikes/policy-language/`.

### Gates (pass/fail)

A candidate that fails any gate is excluded, whatever its score.

| ID | Gate | Rationale | How assessed |
|---|---|---|---|
| GATE-1 | **Precise semantics.** Evaluation semantics are specified precisely enough (formal semantics, a normative spec, or a reference implementation with a spec) to encode in a solver without guessing | No formal verification without defined meaning (G3) | Desk research (.3) |
| GATE-2 | **Expressive enough.** Can express the reference scenario in `spikes/policy-language/inputs/`: attribute-based data access with column- and row-level conditions, *and* tool-call authorization with parameter conditions | G1, G4 | Spike |
| GATE-3 | **Analyzable fragment.** A decidable (or at least solver-tractable) subset of the language exists that covers the reference scenario, and lint can enforce that subset | G3: formal proof preferred | Desk research, confirmed in spike |
| GATE-4 | **Open.** The spec and at least one evaluator are openly licensed, and using the language needs no proprietary service | Longevity, no lock-in | Desk research |

**Standards status is a weighted criterion, not a gate.** OPA/Rego,
OpenFGA, SAPL and Cerbos are in scope at the project owner's request,
and none of them is a standards-body specification. A gate would
exclude them before any evidence is gathered. Instead the language's
standing is scored (W4), together with how widely it is actually used.

### Weighted criteria

Each criterion is scored 0–5 and multiplied by its weight. Weights sum
to 100, so the maximum score is 500.

| ID | Criterion | Weight | Notes |
|---|---|---|---|
| W1 | **Formal analyzability and verification tooling** | **25** | Top weight, per intent G3. Covers: existing SMT encodings or verified analyzers; produces counterexamples; can prove policy equivalence or subsumption (needed for G5 soundness and G6 access diffs); how large the decidable fragment is |
| W2a | Translation fit: Lake Formation / IAM | 7 | Allow-only target. How naturally the language's permit/deny maps to tag expressions and data cells filters; constructs that cannot be translated |
| W2b | Translation fit: AgentCore Policy (Cedar) | 7 | Cedar is native here, so other languages need a translator to Cedar |
| W2c | Translation fit: Google Agent Gateway (IAM UAP + CEL) | 6 | Tests whether the IR is really neutral. Languages that already use CEL get credit |
| W3 | **Audit evidence** | 10 | Intent G3b. Can produce proof artifacts and per-rule traceability, and can explain decisions ("why is X allowed?") |
| W4 | Standards status and adoption | 10 | 5 = ratified by a standards body and widely deployed; 3 = ratified with little use, *or* de-facto standard (CNCF graduated, many production users); 1 = single-vendor open source |
| W5 | Tooling maturity | 10 | Parser, validator, test framework, and formatter/LSP; availability in candidate implementation languages (Go, Rust, Python, Kotlin) |
| W6 | Human readability and reviewability | 8 | Can a security reviewer or data steward read a policy diff and understand who gains access? |
| W7 | LLM authoring accuracy | 7 | How often an AI agent writes valid, correct policy without help, measured in the spike with a fixed prompt set |
| W8 | Community, governance, longevity | 5 | Governance model, release activity, number of maintainers, foundation backing |
| W9 | Interop | 5 | AuthZEN request/response compatibility, CEL compatibility, and whether import/export to other languages exists |

### W1 scoring anchors

W1 dominates the decision, so its scale is anchored:

| Score | Meaning |
|---|---|
| 5 | A published, maintained formal/SMT analysis of the language exists. It proves equivalence and subsumption and returns counterexamples, and it covers the reference scenario |
| 4 | A formal semantics exists and a decidable fragment covers the scenario. We would build the encoding, but the path is documented in the literature |
| 3 | Partial formal tooling exists (for example, finding conflicts only, or analysis bounded to one request at a time). Full proofs need significant new work |
| 2 | Only exhaustive or testing-based analysis is practical. Formal proof needs restricting the language heavily |
| 1 | The language is Turing-complete or close to it, and no practical formal analysis of the needed properties exists |
| 0 | No meaningful static analysis is possible |

### Tie-breaking

If the top two candidates are within 25 points (5%), the one with the
higher W1 wins. If W1 is also tied, the higher W2 total wins.

## Considered Options

Each option is assessed against the gates in authztools-n1f.3 and
spiked if shortlisted.

| Option | Category | Gates | Shortlisted | Spike |
|---|---|---|---|---|
| XACML 3.0 + ALFA | Standard (OASIS) | TBD | TBD | `spikes/policy-language/xacml-alfa/` |
| Cedar | Open source (AWS-originated); native to AgentCore | TBD | TBD | `spikes/policy-language/cedar/` |
| NGAC | Standard (NIST / ANSI INCITS 565) | TBD | TBD | `spikes/policy-language/ngac/` |
| ODRL | Standard (W3C Recommendation) | TBD | TBD | `spikes/policy-language/odrl/` |
| OPA / Rego | De-facto (CNCF graduated) | TBD | TBD | `spikes/policy-language/opa-rego/` |
| OpenFGA | De-facto (CNCF), Zanzibar-style ReBAC | TBD | TBD | `spikes/policy-language/openfga/` |
| SAPL | Open source | TBD | TBD | `spikes/policy-language/sapl/` |
| Cerbos | Open source | TBD | TBD | `spikes/policy-language/cerbos/` |

## Evaluation Matrix

_Populated from spike `findings.md` files (authztools-n1f.5–.13)._

| Criterion (weight) | XACML/ALFA | Cedar | NGAC | ODRL | OPA | OpenFGA | SAPL | Cerbos |
|---|---|---|---|---|---|---|---|---|
| W1 (25) | | | | | | | | |
| W2a (7) | | | | | | | | |
| W2b (7) | | | | | | | | |
| W2c (6) | | | | | | | | |
| W3 (10) | | | | | | | | |
| W4 (10) | | | | | | | | |
| W5 (10) | | | | | | | | |
| W6 (8) | | | | | | | | |
| W7 (7) | | | | | | | | |
| W8 (5) | | | | | | | | |
| W9 (5) | | | | | | | | |
| **Total (/500)** | | | | | | | | |

## Decision Outcome

_Pending._

### Consequences

_Pending. Must cover: what is lost compared with the runner-up; how the
IR keeps the decision reversible; whether more than one front end is
supported; and effects on intent open questions #4 (verification
engine) and #6 (implementation language)._

## More Information

- Intent: [intent.md](../../intent.md) §6 and open question #1
- Research: [AgentCore Policy](../research/agentcore-policy.md),
  [Google Agent Gateway](../research/gcp-agent-gateway.md)
- Spike inputs: [spikes/policy-language/inputs/](../../spikes/policy-language/inputs/)
- Tracking: beads epic `authztools-n1f`

---
status: accepted
date: 2026-12-12
decision-makers: Kevin Brockhoff
---

# ADR-0002: Target Enforcement Gaps, Temporal Caps, and Keto Tuple Ownership

## Context and Problem Statement

ADR-0001 left three questions open in [intent.md](../../intent.md) §13.
All three are about what a target cannot enforce, or who owns the data
the verifier reasons about.

1. **OQ #8, Google end-user and argument rules.** Google Agent Gateway
   evaluates egress IAM against the **agent identity only**. Its UAP CEL
   has no tool-argument attributes. So rules that condition on the end
   user (A0, A1, P6.agent) or on argument values (A2) cannot be enforced
   at that gateway. Research: [gcp-agent-gateway.md](../research/gcp-agent-gateway.md).
2. **OQ #10, AgentCore temporal session IDs.** AgentCore keeps Dogwood
   temporal history per session ID, and the **caller** chooses that ID.
   Starting a new session resets rate and budget caps. Dogwood replay
   confirmed this (`spikes/policy-language/dogwood/`).
3. **OQ #11, Keto relationship ownership.** Either the tool generates
   every relation tuple from the relationship snapshot, or applications
   write relationships and the tool owns only the OPL namespaces. Two
   safety measures depend on the choice: flattening relations used
   under `!` (intent §8d.2) and materialising attribute conditions
   (§8d.6). Both are safe only if their inputs are current.

The project's constraints apply: no runtime PDP (§5), never fail open
(G5), and a gap is reported, never silently widened.

## Decision 1: Google gaps (OQ #8): accept by default; per-role-class identities opt-in

- **Default: option (a), accept the gap.**
  - A rule that conditions on the end user or on tool arguments is not
    translated to Google. Its permits are omitted, so the tool is denied
    on Google (fail closed).
  - Each such rule appears in the untranslatable report and as an
    acknowledged gap in the audit report (`acknowledged: true` in the
    report's `targets[].untranslatable`).
  - The compensating controls are recorded as assumptions in the trust
    base and are never counted as enforcement: the scopes of the
    delegated (3LO) token, and the tool's own checks.
- **Opt-in: option (b), per-role-class agent identities.**
  - Configuration can split one agent into one Agent Identity per role
    class. The UAP then grants each identity only the tools its role
    class may call.
  - This recovers end-user-role rules (A0/A1), but not argument bounds
    (A2), which stay untranslatable.
  - The mapping from role class to agent identity becomes a
    `data-binding` assumption. Soundness of this mode is checked like
    the default mode. The Cedar spike's `--mode role-class` already
    passes exhaustively.
- **Rejected:**
  - (c), our own `CONTENT_AUTHZ` extension, because it is a runtime PDP,
    which §5 rules out.
  - (d), ingress authz policies, for the MVP. They add a second policy
    surface, cover end-user checks only, and ingress is not
    default-deny. They can be revisited as a target feature later.

## Decision 2: temporal forbids are defence in depth only (OQ #10)

- **No credit.** A Dogwood temporal `forbid`, such as a rate limit or
  budget, never counts toward the no-holes invariants or translation
  soundness.
- **How the audit report shows it.** The report records it in two
  places:
  - the trust base has a `temporal` assumption, "session ID chosen by
    the caller";
  - each such rule gets a `DW-SESSION-1` finding at level `note`, so
    reviewers can see the cap is advisory.

  Trace properties about the cap (for example, "at most N refunds per
  window") stay `tested` through Dogwood replay, as intent §5 says. A
  passing replay does not change the "defence in depth" label.
- **Classify temporal conditions by how a session reset moves them.**
  A reset empties the history. What matters is whether the condition
  can become **true** as a result:
  - **Fail closed on reset (`DW-SESSION-0`).** A condition in a
    `permit` that needs past events to be *present* only gets harder to
    satisfy after a reset, so it cannot widen access. Examples:
    `formerly within W X`, `since`, `count(...) >= n`, `sum(...) >= b`.
    These still count.
  - **Reset-sensitive (`DW-SESSION-1`).** A reset makes these
    conditions true:
    - a condition in a `permit` that bounds history from *above*, such
      as `count(...) < n`, `sum(...) <= b`, or an `exists n` that pins
      the count below a limit;
    - a condition in a `forbid` that needs past events to be present
      (the rate and budget forbids above).

    Both are defence in depth only, with the same trust-base assumption
    and note finding.

    The proofs stay sound either way. The verifier treats every
    temporal condition as a free boolean, so "proved modulo history"
    already covers the condition being true. What a reset breaks is the
    cap, not the proof.

  Lint decides which side of the boundary a condition is on from the
  operator and the comparison. A condition it cannot classify is
  reported as `DW-SESSION-1`. This narrows ADR-0001 revision 1, which
  said that every permit prerequisite fails closed.
- **Revisit trigger.** AWS documents, and a live probe confirms, that
  the gateway assigns the session ID or binds it to the authenticated
  principal. Then a deployment could declare that binding as a
  `platform-model` assumption, and temporal forbids could be counted.
  That needs a new ADR revision.

## Decision 3: the tool generates every Keto tuple (OQ #11)

- **The relationship snapshot is the single source of truth.** The
  tool writes every relation tuple, together with the OPL namespaces
  and `keto.yml`, at apply time.
- **Compile-time safety measures.** Flattening negated relations,
  computing `max_read_depth`, and materialising attribute conditions
  are all done at compile time, from the snapshot. The verifier proves
  properties of exactly the tuples that will be written.
- **Drift.** Any live tuple the tool did not generate is drift
  (§8d.8). That includes tuples written directly by applications. A
  stale materialised forbid (§8d.6) is detected by re-checking the
  materialisation against the current snapshot on every drift run.
- **What applications must do.** They change relationships by updating
  the snapshot source, not by writing to Keto. This matches §8d.7: the
  write API must not be reachable by applications.
- **Not chosen for the MVP:** applications writing tuples, whether
  hybrid or exclusive. Both need a runtime sync service that redoes
  flattening and materialisation and re-verifies on live tuples. A
  later ADR can add that if a deployment needs application-written
  relationships.

## Consequences

- **The success criteria are unchanged.** A0–A2 on Google are reported
  gaps by default (intent §10). In per-role-class mode, A0/A1 move from
  "gap" to "enforced", and A2 stays a gap.
- **IR and translator.**
  - The Google translator needs a role-class mode.
  - The IR needs a role-class → agent-identity binding input.
- **Lint.** `DW-SESSION-1` is a note-level finding plus a trust-base
  entry, not an error.
- **Keto.**
  - The translator emits the full tuple set.
  - The drift check treats foreign tuples as drift.
  - `authztools-nst` (live differential and drift) and `authztools-x96`
    (depth safety) can assume the tool owns all tuples.
- **Reversibility.**
  - Decision 1: high. Option (b) is opt-in, and (d) can be added later.
  - Decision 2: high. It is a reporting rule.
  - Decision 3: moderate. Moving to application-written tuples later
    means building the runtime sync and live re-verification that this
    decision avoids.

## More Information

- Intent: [intent.md](../../intent.md) §13 open questions 8, 10 and 11
- Audit report: [docs/design/audit-report.md](../design/audit-report.md) §5.3, §6
- Tracking: beads `authztools-25e`, `authztools-7w6`, `authztools-80v`

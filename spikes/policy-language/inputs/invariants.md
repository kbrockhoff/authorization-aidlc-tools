# Invariants (properties to prove)

These are **universally quantified** properties over all principals,
resources, actions, attribute values and tool inputs in the modeled
domain. They are not sample checks. Each spike reports the **assurance
level** it can reach for each one (intent G3): `proof` > `exhaustive`
> `tested`. It also reports whether a violation comes with a concrete
counterexample.

The first five are required in every spike. I6 is a translation
property, required wherever a spike prototypes a target mapping.

| ID | Property | Quantified over | Rules |
|---|---|---|---|
| I1 | **PII confidentiality.** No principal with `pii_access = false` can read any column with `pii = true`, directly or through any agent tool | principals × columns × paths (direct, agent) | P3, A0 |
| I2 | **Contractor exclusion.** No principal with `employment = contractor` can perform any action on a `confidential` resource, directly or through an agent | principals × resources × actions × paths | P6, A0 |
| I3 | **Delegation ceiling.** For every end user *u*, tool call *t* and input *x*: if the agent may make *t(x)* on behalf of *u*, then *u* satisfies the data-plane and agent rules that *t* depends on | users × tools × inputs | A0, A1 |
| I4 | **No destructive agent actions.** No agent can invoke any tool with `destructive_hint = true`, for any user or input, **including tools added later** | users × tools (open set) × inputs | A3, A4 |
| I5 | **Administration is closed.** No data principal can `alter`, `drop`, `manage_tags` or `grant` on any resource, and so cannot widen its own access | principals × resources × admin actions | P7 |
| I6 | **Translation soundness.** For each target *T*: effective access under the generated configuration ⊆ access allowed by the source policy. Every allowed access that cannot be expressed on *T* is reported | target × principals × resources × actions | G5 |

## Notes

- **I3 crosses targets.** It relates agent-plane decisions (AgentCore
  or Google) to data-plane decisions (Lake Formation). A language or IR
  that cannot state I3 directly should say how it would be checked.
- **I4 covers an open set of tools.** Proving it means showing that no
  allow rule matches an unknown tool name, which is a structural
  property of the policy and not a test over the known tools.
- **I6 depends on a model of each platform's semantics.** Each spike
  should state which platform behaviors it assumed: for example, that
  Lake Formation grants combine as a union, and how LF-Tag inheritance
  works. Those assumptions become the trust base listed in the audit
  report (G3b).

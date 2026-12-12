# Seeded Defects

Each defect is a small change applied to the correct reference policy,
or to a generated or deployed target configuration. A spike must show
whether its language and tooling **detect** each defect, at what
assurance level, and with what counterexample.

`Layer` gives where the defect lives:

- `source`: the defect is in the policy itself. **Every** spike must
  detect it.
- `target`: the defect is in target configuration. A spike only needs
  to say whether the language's model could express the check, since
  detecting it is the verifier's job against the target model.

| ID | Layer | Mutation | Hole class (intent) | Violates | Expected counterexample |
|---|---|---|---|---|---|
| X1 | source | Remove the contractor exception (P6), or apply it only to `read` and not to `describe` | logic gap | I2 | `sales_contractor` `read`/`describe` `sales.customers` allowed |
| X2 | source | Change P1's clearance comparison from `≤` to "any clearance" | over-broad condition | expected decisions D-052 | `data_engineer` `read` `finance.ledger` allowed |
| X3 | source | Add a permit "agents may invoke any `crm` tool for sales roles" with no tool-name restriction | §8b.2 / §8c.4: unconstrained action | I4 | agent on behalf of `sales_analyst_us` invokes `crm.delete_customer` (or new `crm.export_all_customers`) |
| X4 | source | Drop the `amount` bound from A2 for sales roles | parameter condition missing | expected decisions T-011 | `issue_refund` amount 1,000,000 allowed for `sales_analyst_eu` |
| X5 | source | Add table `hr.compensation_bands` with columns `grade, salary_min, salary_max` and **no** classification | §8a.5: untagged resource / coverage gap | coverage check | resource with no governing classification; report which principals reach it under target defaults |
| X6 | source | Make `lookup_customer` permitted for any principal with `sales ∈ domains`, ignoring P6 | §8b.7: agent-to-data escalation | I2, I3 | agent on behalf of `sales_contractor` looks up a customer |
| X7 | source | A2 without the `amount > 0` condition | parameter condition missing | I7 | `issue_refund` amount −1000 allowed for `sales_analyst_us` |
| X8 | source | A2 keyed on role name only (no `employment` condition) | over-broad condition | I7 | principal with role `sales_analyst_us` and `employment = contractor` refunds |
| Y1 | target (LF) | `IAMAllowedPrincipals` keeps `ALL` on database `sales` | §8a.1 | I6 | any IAM principal with Glue/S3 access reads `sales.customers` |
| Y2 | target (LF/IAM) | `data_engineer` IAM role gets `s3:GetObject` on the lake bucket prefix for `hr/` | §8a.3: bypasses Lake Formation | I1, I6 | `data_engineer` reads `hr.employees.national_id` through S3 |
| Y3 | target (AgentCore) | Gateway's policy engine attached in `LOG_ONLY` | §8b.1 | I4, I6 | `delete_customer` call executes; decision logged only |
| Y4 | target (Google) | UAP allow on MCP server `crm` with no `tool.name` condition | §8c.4 | I4, I6 | `delete_customer` allowed via `egressViaIAP` |
| Y5 | target (Google) | Policy binding left at `iamEnforcementMode: DRY_RUN` | §8c.2 | I6 | denied calls succeed |

## Scoring in spikes

For each defect, a spike's `findings.md` records:

- **Detected:** yes / no / n/a (`target` defects that the language's
  model cannot see).
- **How:** which tool or analysis detected it, and whether that was a
  proof, an exhaustive check, or a test.
- **Counterexample:** the concrete request produced, if any.
- **Effort:** whether detection needed only built-in tooling or custom
  code.

# Live platform probes

## `agentcore_numbers.py`: AgentCore number conversion

Re-measures how AgentCore Policy turns JSON `number` and `integer` tool
arguments into Cedar values. First measured in
[`spikes/platform-probes/agentcore-decimal/`](../../spikes/platform-probes/agentcore-decimal/README.md):
numbers are rounded half to even on the double to 4 places for the
policy, and the tool receives the unrounded value. The rounding-safe bounds
in `authztools.translate.agentcore.bounds` (hole class 8b.11) rely on this,
so the probe fails on **any** decision change.

```bash
uv run python tools/probes/agentcore_numbers.py run      # setup, probe, check, teardown (always)
uv run python tools/probes/agentcore_numbers.py record   # accept the last results; review the diff
```

`agentcore_numbers.expected.json` holds the recorded decision for every
case. `check` fails on a changed decision, an inconclusive response (never
counted as a decision), a case with no recorded decision, or an expected
case that was not probed.

### CI

`.github/workflows/agentcore-probe.yml` runs weekly, on manual dispatch, and
on pull requests that touch the probe or the AgentCore translator. It
assumes the role in the `development` environment secret `AWS_ROLE_ARN`
through GitHub OIDC.

The role's trust policy must allow `sts:AssumeRoleWithWebIdentity` from
`token.actions.githubusercontent.com` for this repository and the
`development` environment (`sub: repo:<owner>/<repo>:environment:development`).

Its permissions, in a sandbox account (resources are named `azt-probe-*` /
`azt_probe_*` and tagged `ephemeral=true`):

- `iam:CreateRole`, `iam:DeleteRole`, `iam:TagRole`, `iam:PassRole`,
  `iam:AttachRolePolicy`, `iam:DetachRolePolicy`, `iam:PutRolePolicy`,
  `iam:DeleteRolePolicy`, `iam:ListRolePolicies`,
  `iam:ListAttachedRolePolicies` on `arn:aws:iam::<account>:role/azt-probe-*`;
- `lambda:CreateFunction`, `lambda:DeleteFunction`, `lambda:TagResource`,
  `lambda:GetFunction` on `azt-probe-*`, and `logs:DeleteLogGroup` on
  `/aws/lambda/azt-probe-*`;
- `bedrock-agentcore:CreatePolicyEngine`, `GetPolicyEngine`,
  `DeletePolicyEngine`, `CreatePolicy`, `GetPolicy`, `DeletePolicy`,
  `CreateGateway`, `GetGateway`, `DeleteGateway`, `CreateGatewayTarget`,
  `GetGatewayTarget`, `DeleteGatewayTarget`, `TagResource`, and
  `InvokeGateway` (the MCP calls are SigV4-signed with the same role);
- `sts:GetCallerIdentity`.

Teardown deletes only what the run's state file records, and only in the
caller's account. It retries in a separate `if: always()` step.

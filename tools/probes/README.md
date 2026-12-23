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
assumes the role in the environment secret `AWS_ROLE_ARN` through GitHub
OIDC: `development` (`main` only) for the schedule and dispatch,
`development-pr` (reviewer approval) for pull requests.

Sample least-privilege IAM for that role is in [`iam/`](iam/README.md):

- a trust policy for this repository's `development` and `development-pr`
  environments;
- a permissions policy scoped to the probe's `azt-probe-*` and
  `ephemeral=true` resources;
- the permissions boundary the probe puts on every role it creates.

Teardown deletes only what the run's state file records, and only in the
caller's account. It retries in a separate `if: always()` step.

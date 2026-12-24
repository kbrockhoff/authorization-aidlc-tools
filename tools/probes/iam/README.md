# IAM for the AgentCore probe workflow

Sample least-privilege IAM for `.github/workflows/agentcore-probe.yml`.
Replace `ACCOUNT_ID` with the sandbox account before use.

| File | What |
|---|---|
| `trust-policy.json` | Trust policy for the CI role: GitHub OIDC, only this repository's `development` and `development-pr` environments |
| `permissions-policy.json` | The CI role's permissions: only `azt-probe-*` roles, function and log group, and AgentCore resources tagged `ephemeral=true` |
| `permissions-boundary.json` | Boundary the CI role must put on every role it creates (`azt-probe-boundary`). It caps them at the echo function's logs, invoking `azt-probe-*` functions, and policy evaluation |

## Why it is shaped this way

- **Trust.** `sub` is exactly one of
  `repo:kbrockhoff/authorization-aidlc-tools:environment:development` or
  `...:environment:development-pr`, which is what GitHub issues to a job
  that uses that environment.
  - Access Analyzer warns that a branch is not pinned. An
    environment-scoped subject cannot carry the branch, so the GitHub
    environments carry the restriction instead (below).
  - Fork pull requests get no OIDC token, so the workflow skips them.
- **GitHub environments.** Deployment branch rules match `GITHUB_REF`,
  which is `refs/pull/<n>/merge` for a pull request. Required reviewers
  would also hold the weekly schedule. So there are two environments:

  | Environment | Used by | Deployment refs | Reviewers |
  |---|---|---|---|
  | `development` | schedule, `workflow_dispatch` | branch `main` | none |
  | `development-pr` | `pull_request` | `refs/pull/*/merge` | required |

  Every pull-request run waits for a reviewer before it can assume the
  role. A run from any other branch (a dispatch, say) is refused.
- **No privilege escalation through created roles.** The CI role can create
  roles and put inline policies on them, but `iam:CreateRole`,
  `iam:PutRolePolicy` and `iam:AttachRolePolicy` require the
  `azt-probe-boundary` permissions boundary. Only the AWS managed
  `AWSLambdaBasicExecutionRole` may be attached, and `iam:PassRole` is limited
  to Lambda and AgentCore.
- **AgentCore resources are found by tag.** Gateway and policy-engine ids are
  generated, so creation requires the request tags `ephemeral=true` and
  `project=authorization-aidlc-tools` (the probe sets both). Every other
  gateway and engine action requires the resource tag `ephemeral=true`.
  `TagResource` shares the create statement: it needs the same two request
  tags but is not limited by ARN. An earlier version limited it to
  probe-named ARNs; the deployed role needed it widened, and IAM offers
  nothing narrower: `CreateGateway` depends on `TagResource`, the ARNs use
  generated ids, and no condition key tells a create-time tag from a later
  one. Without more, the role could tag an unrelated gateway or engine
  `ephemeral=true` and then delete it. So an explicit Deny refuses
  `TagResource`, `UntagResource`, `DeleteGateway` and `DeletePolicyEngine`
  on any resource tagged `bc-deletiondate=never`. A new resource has no
  such tag, so the probe's own creates still work. **Tag every AgentCore
  resource in the sandbox account that must survive
  `bc-deletiondate=never`**; an untagged one is still exposed.
  `ListGatewayTargets` is scoped to `azt-probe-*` gateway ARNs, without a tag
  condition.
  Policies inside an engine have no tag condition key, so their own
  statement is scoped by ARN only. Their engine is still tag-checked.
- **Workload identities.** A gateway gets a workload identity in the
  `default` directory. The role can create, read and delete only
  `azt-probe-*` identities there.
- **Region** is pinned to `us-east-1`, as in the workflow.

All three documents were checked with IAM Access Analyzer `ValidatePolicy`:

- the permissions policy and the boundary have no findings;
- the trust policy has only the branch warning above, plus a generic
  suggestion about the audience claim.

## Create or update the role

```bash
ACCOUNT_ID=111122223333          # the sandbox account
ROLE=authztools-agentcore-probe-ci
cd tools/probes/iam
for f in trust-policy permissions-policy permissions-boundary; do
  sed "s/ACCOUNT_ID/$ACCOUNT_ID/g" "$f.json" > "/tmp/$f.json"
done

# The GitHub OIDC provider (skip if the account already has it)
aws iam create-open-id-connect-provider \
  --url https://token.actions.githubusercontent.com --client-id-list sts.amazonaws.com

aws iam create-policy --policy-name azt-probe-boundary \
  --policy-document file:///tmp/permissions-boundary.json
aws iam create-role --role-name "$ROLE" \
  --assume-role-policy-document file:///tmp/trust-policy.json --max-session-duration 3600
aws iam put-role-policy --role-name "$ROLE" --policy-name agentcore-probe \
  --policy-document file:///tmp/permissions-policy.json

# GitHub environments. The subshell stops at the first failed command, so a
# failed list or delete never leaves an old branch rule beside the new one,
# and the secrets are set only after every rule is in place.
(
set -euo pipefail
REPO=kbrockhoff/authorization-aidlc-tools
REVIEWER_ID=$(gh api users/kbrockhoff --jq .id)
# Remove any existing branch rules first, so only the ones below remain.
clear_branch_policies() {
  local ids id
  ids=$(gh api "repos/$REPO/environments/$1/deployment-branch-policies" \
    --jq '.branch_policies[].id')
  for id in $ids; do
    gh api -X DELETE "repos/$REPO/environments/$1/deployment-branch-policies/$id"
  done
}
# development: main only, no reviewers (the schedule must run unattended)
gh api -X PUT "repos/$REPO/environments/development" --input - <<'EOF'
{"reviewers": [],
 "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
EOF
clear_branch_policies development
gh api -X POST "repos/$REPO/environments/development/deployment-branch-policies" \
  -f name=main -f type=branch
# development-pr: pull-request merge refs only, a reviewer approves each run
gh api -X PUT "repos/$REPO/environments/development-pr" --input - <<EOF
{"reviewers": [{"type": "User", "id": $REVIEWER_ID}], "prevent_self_review": false,
 "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
EOF
clear_branch_policies development-pr
gh api -X POST "repos/$REPO/environments/development-pr/deployment-branch-policies" \
  -f 'name=refs/pull/*/merge' -f type=branch
for env in development development-pr; do
  gh secret set AWS_ROLE_ARN --env "$env" --repo "$REPO" \
    --body "arn:aws:iam::$ACCOUNT_ID:role/$ROLE"
done
)
```

To change an existing role, use these commands:

- `aws iam update-assume-role-policy` for the trust policy;
- `aws iam put-role-policy` again for the permissions;
- `aws iam create-policy-version --set-as-default` for the boundary.

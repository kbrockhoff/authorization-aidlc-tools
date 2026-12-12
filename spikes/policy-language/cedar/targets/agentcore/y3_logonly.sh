#!/usr/bin/env bash
# Y3: policy engine attached in LOG_ONLY. Platform model (agentcore-policy.md
# §2.2): engine-level LOG_ONLY lets every call through, so the effective
# policy set is "permit everything". SymCC checks effective ⊆ source on
# the delete_customer and a future-tool environment.
set -uo pipefail
cd "$(dirname "$0")/../.."
OUT=out; mkdir -p $OUT
python3 - <<'PY'
import json
plan = {"gateway": "crm-gw", "policyEngineConfiguration": {"mode": "LOG_ONLY"}}
# effective-policy model of the attachment
eff = 'permit (principal, action, resource);\n' if plan["policyEngineConfiguration"]["mode"] == "LOG_ONLY" else open("out/agentcore_all.cedar").read()
open("out/agentcore_effective_Y3.cedar", "w").write(eff)
PY
for a in crm___delete_customer crm___future_tool; do
  .tools/bin/cedar symcc --cvc5-path .tools/bin/cvc5 --counterexample \
    --principal-type AgentCore::OAuthUser --action "AgentCore::Action::\"$a\"" --resource-type AgentCore::Gateway \
    -s $OUT/agentcore_bridge.cedarschema implies \
    --policies1 $OUT/agentcore_effective_Y3.cedar --policies2 $OUT/source_agent_in_bridge.cedar | head -3
done

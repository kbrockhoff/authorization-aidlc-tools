#!/usr/bin/env bash
# Reproduce every result of the Cedar spike. See README.md for setup.
set -uo pipefail
cd "$(dirname "$0")"
export PATH="$PWD/.tools/bin:$PATH"
export CVC5="$PWD/.tools/bin/cvc5"
PY="$PWD/.tools/venv/bin/python"
mkdir -p out results
status=0
step() { echo; echo "=== $*"; }

step "0. entities + validate + lint"
$PY scripts/gen_entities.py
cedar validate -s policy/schema.cedarschema -p policy/policies.cedar --validation-mode strict || status=1
$PY scripts/lint.py || status=1

step "1. expected decisions (40 cases, real Cedar evaluator)"
$PY scripts/run_cases.py --json results/cases.json || status=1

step "2. invariants I1-I5, I7 (+R1) with SymCC, plus hygiene"
$PY scripts/verify.py --hygiene --json results/invariants.json || status=1

step "3. target: Lake Formation plan + I6 (and Y1/Y2 seeded target defects)"
$PY targets/lakeformation/lf_translate.py || status=1
$PY targets/lakeformation/lf_translate.py --mutate Y1 | grep -E "soundness|completeness"
$PY targets/lakeformation/lf_translate.py --mutate Y2 | grep -E "soundness|completeness"
$PY targets/lakeformation/lf_translate.py > /dev/null  # restore unmutated outputs

step "4. target: AgentCore-restricted Cedar + I6 proof (and seeded translator bugs, Y3)"
$PY targets/agentcore/agentcore_translate.py --mutate LIKE | grep -E "validates|⊆|I4"
$PY targets/agentcore/agentcore_translate.py --mutate NOGUARD | grep -E "validates|⊆|I4"
$PY targets/agentcore/agentcore_translate.py || status=1
targets/agentcore/y3_logonly.sh

step "5. target: Google UAP + untranslatable report (and Y4/Y5)"
$PY targets/google/google_translate.py --mode role-class || status=1
$PY targets/google/google_translate.py --mutate Y4 | grep -E "soundness|counterexample" | head -3
$PY targets/google/google_translate.py --mutate Y5 | grep -E "soundness|counterexample" | head -3
$PY targets/google/google_translate.py || status=1

step "6. seeded source defects X1-X8"
$PY defects/run_defects.py

step "7. keep generated trust-base files (models, bindings, assumptions)"
mkdir -p results/generated
cp out/lf_model.cedar out/lf_bindings.cedar out/agentcore_all.cedar out/agentcore_plus_assumptions.cedar \
   out/agentcore_bridge.cedarschema out/source_agent_in_bridge.cedar out/I3_residual.cedar results/generated/

step "8. audit report"
$PY scripts/audit_report.py || status=1

echo; echo "run.sh overall status: $status (0 = reference policy passes everything)"
exit $status

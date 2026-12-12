#!/usr/bin/env bash
# Reproduce every result of the ReBAC / Ory Keto spike. See README.md for setup.
set -uo pipefail
cd "$(dirname "$0")"
PY=python3
status=0
step() { echo; echo "=== $*"; }

step "0. snapshot + strict validation"
$PY -I scripts/gen_entities.py
../cedar/.tools/bin/cedar validate -s policy/schema.cedarschema -p policy/policies.cedar --validation-mode strict || status=1

step "1. expected decisions (real Cedar evaluator)"
$PY -I scripts/run_cases.py --json results/cases.json || status=1

step "2. ReBAC invariants RB1-RB7 with SymCC (all relationship graphs)"
$PY -I scripts/verify.py --json results/invariants.json || status=1

step "3. seeded SOURCE defects S1 (ban rule missing), S2 (intersection written as union)"
$PY -I scripts/verify.py --policies defects/S1/policies.cedar | grep -E "^RB" ; true
$PY -I scripts/verify.py --policies defects/S2/policies.cedar | grep -E "^RB" ; true

step "4. Keto translation + I6 proof (Cedar model of the Keto config => source)"
$PY -I targets/keto/translate.py || status=1
grep -q '"I6_proof": "proved"' targets/keto/out/summary.json || status=1

step "5. I6 exhaustive: real Keto v26.2.0 vs real Cedar on every request in the snapshot"
$PY -I targets/keto/keto_diff.py --json results/keto_diff.json || status=1

step "6. seeded TRANSLATOR defects K1-K5"
$PY -I targets/keto/run_mutants.py || status=1

echo; echo "run.sh overall status: $status (0 = reference translation passes everything)"
exit $status

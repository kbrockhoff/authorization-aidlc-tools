#!/usr/bin/env bash
# Reproduce every result of the Cedar + Dogwood temporal spike. See README.md for setup.
set -uo pipefail
cd "$(dirname "$0")"
PY=python3
DW=.tools/bin/dogwood
status=0
step() { echo; echo "=== $*"; }

step "0. dogwood validate"
$DW validate --policy-schema policy/schema.cedarschema policy/policies.dw || status=1

step "1. lower to Cedar, SymCC invariants D1-D4, fail-closed folding proof, temporal lint"
$PY -I scripts/verify.py --json results/verify.json || status=1
mkdir -p results/generated && cp out/lowered.cedar out/lowered.cedarschema out/folded_failclosed.cedar results/generated/

step "2. replay traces with the Dogwood reference evaluator (one trace = one session)"
$PY -I scripts/replay.py --json results/replay.json || status=1

step "3. seeded defect TP1 (tp(t) outside formerly): replay must FAIL on it"
if $PY -I scripts/replay.py --policies defects/TP1/policies.dw | grep -E "FAIL|match"; then :; fi
$PY -I scripts/replay.py --policies defects/TP1/policies.dw > /dev/null && { echo "TP1 NOT caught"; status=1; } || echo "TP1 caught by replay"
$PY -I scripts/replay.py > /dev/null  # restore generated traces/variant for the reference policy

echo; echo "run.sh overall status: $status"
exit $status

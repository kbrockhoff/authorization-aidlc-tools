#!/usr/bin/env bash
# Reproduce the XACML 3.0 + ALFA spike end to end (see README.md for setup).
set -euo pipefail
cd "$(dirname "$0")"
PY=.venv/bin/python
export TMPDIR="${TMPDIR:-/tmp}"

echo "== 1. ALFA -> XACML 3.0 (a2x)"
.tools/a2x-target/release/a2x -i alfa -o xacml

echo "== 2. Expected decisions on AuthzForce + SMT cross-check + random differential"
$PY scripts/run_cases.py --random 2000

echo "== 3. Invariants I1-I5 (+ rule hygiene)"
$PY smt/invariants.py --hygiene --json smt/invariants-result.json

echo "== 4. Seeded defects X1-X6"
$PY scripts/run_defects.py

echo "== 5. Targets (I6 + target defects Y1-Y5)"
$PY targets/lakeformation.py
$PY targets/agentcore.py
$PY targets/google.py

echo "== 6. Audit report (G3b)"
$PY scripts/audit.py

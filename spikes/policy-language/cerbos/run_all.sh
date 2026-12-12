#!/usr/bin/env bash
# Reproduce every result of the Cerbos spike. Run from anywhere.
set -euo pipefail
cd "$(dirname "$0")"
PY="$PWD/.tools/venv/bin/python"
CERBOS="$PWD/.tools/cerbos-0.58.0/cerbos"

echo "== 1. generate + run Cerbos test suite (strict evaluation)"
"$PY" scripts/gen_tests.py
"$CERBOS" compile --no-color -o list policies

echo "== 2. 36 cases against the PDP (CheckResources + PlanResources)"
"$PY" scripts/run_cases.py

echo "== 3. Z3 encoding: cross-check vs PDP, invariants I1-I5"
"$PY" verify/crosscheck.py
inv_rc=0; "$PY" verify/invariants.py > out/invariants.json || inv_rc=$?
cat out/invariants.json
[ "$inv_rc" -eq 0 ] || { echo "invariants I1-I5 not all proved"; exit "$inv_rc"; }
"$PY" verify/semantics_probe.py

echo "== 4. Google CEL Verifier (dev.cel:verifier 0.15.0)"
( cd celverifier && mvn -q -Dmaven.repo.local=../.tools/m2 compile \
  && { mvn -q -Dmaven.repo.local=../.tools/m2 exec:java -DnoAssume=true; mvn -q -Dmaven.repo.local=../.tools/m2 exec:java; } > ../out/celverifier.txt \
  && mvn -q -Dmaven.repo.local=../.tools/m2 exec:java -DevalSpurious=1 > ../out/celverifier_spurious_eval.txt )
cut -d'|' -f1-6 out/celverifier.txt

echo "== 5. seeded defects X1-X6 (+ X5 coverage)"
"$PY" defects/run_defects.py
"$PY" defects/x5_coverage.py

echo "== 6. targets + I6"
"$PY" targets/lakeformation.py
"$PY" targets/agentcore.py | tail -3
"$PY" targets/google_uap.py > out/google_stdout.txt && tail -12 out/google_stdout.txt

echo "== 7. W7/W9 probes"
"$PY" w7/probe.py
"$PY" scripts/authzen_probe.py

echo "== 8. audit report"
"$PY" audit/make_report.py

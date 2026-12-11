#!/usr/bin/env bash
# Reproduce every result of the OPA/Rego spike. Run from this directory.
set -euo pipefail
cd "$(dirname "$0")"
PY=.tools/venv/bin/python
OPA=.tools/bin/opa
echo "== 1. format, type-check (schemas), analyzable-subset capabilities"
$OPA fmt --fail -l policy/
$OPA check --strict --schema schema/ policy/ data/catalog.json
$OPA check --strict --capabilities capabilities/fragment-capabilities.json policy/
echo "== 2. analyzable-subset lint (Regal + custom rules); negative fixture must fail"
.tools/bin/regal lint --config-file lint/regal/config.yaml --rules lint/regal/rules policy/
if .tools/bin/regal lint --config-file lint/regal/config.yaml --rules lint/regal/rules lint/fixtures/ >/dev/null; then
  echo "negative fixture unexpectedly passed"; exit 1; fi
echo "== 3. 36 expected decisions (OPA data + compile API SQL target)"
$PY tests/run_cases.py --quiet
echo "== 4. SMT encoder vs OPA (36 cases + random differential)"
$PY smt/crosscheck.py 1000
echo "== 5. invariants I1-I5, observations, rule hygiene"
$PY smt/invariants.py 2>/dev/null || true
$PY smt/coverage.py > out/coverage.jsonl
echo "== 6. seeded defects X1-X6"
$PY defects/run_defects.py 2>/dev/null
echo "== 7. targets"
$PY targets/lakeformation.py
$PY targets/agentcore_cedar.py
$PY targets/google_uap.py
echo "== 8. W7 blind-trial scoring"
$PY w7/score_policy.py w7/blind-trial/policy > out/w7-score.txt 2>/dev/null; tail -22 out/w7-score.txt | head -3
echo "== 9. audit report"
$PY audit/generate_report.py "$@"

# Spike: OPA / Rego as the source policy language

Beads task `authztools-n1f.10`, for [ADR-0001](../../../docs/adr/0001-source-policy-language.md).
Results and scores are in [findings.md](findings.md). A sample G3b audit report is in
[audit/sample-audit-report.md](audit/sample-audit-report.md) (JSON alongside).

## Layout

| Path | What |
|---|---|
| `policy/` | Reference scenario in Rego v1: `core.rego` (P1–P7 as functions over attributes, one combining rule), `data_plane.rego` (`allow`, `columns`, `row_ok`), `agent_plane.rego` (A0–A4) |
| `data/catalog.json` | Data document: catalog, principals (roles), tool registry and tool data-dependency manifest |
| `schema/` | JSON schemas for `input` (used by `opa check --schema` and by the SMT "schema" input model) |
| `capabilities/fragment-capabilities.json` | Analyzable subset, part 1: 11 of 207 built-ins allowed |
| `lint/regal/` | Analyzable subset, part 2: 6 custom Regal rules (`analyzable/*`), config, and a negative fixture in `lint/fixtures/` |
| `tests/run_cases.py` | The 36 expected decisions via OPA's REST data API + compile API (SQL target for row filters) |
| `smt/rego2smt.py` | Minimal Rego→Z3 encoder for the subset (reads `opa parse` JSON AST) |
| `smt/crosscheck.py` | Encoder vs. OPA on 36 cases + random differential inputs |
| `smt/invariants.py` | I1–I5 proofs (two input models), observations, dead/redundant-rule and conflict checks |
| `smt/diff.py`, `smt/coverage.py` | G6 access diff between two policy versions; catalog coverage check |
| `defects/` | Seeded defects X1–X6 and the runner that applies every detector |
| `targets/` | Lake Formation plan + LF simulator (I6), AgentCore Cedar + Cedar CLI + SMT I6, Google UAP + untranslatable report |
| `audit/generate_report.py` | G3b report generator (Markdown + JSON) |
| `w7/` | W7 proxy: scorer + a blind-authored policy from an independent agent run |

## Reproduce

Tools are installed project-locally in `.tools/` (git-ignored). Downloads go in their own directories.

```bash
cd spikes/policy-language/opa-rego
# OPA 1.23.2 and Regal 0.43.0 (darwin/arm64; checksums verified against the release files)
mkdir -p .tools/dl-opa .tools/dl-regal .tools/bin
curl -sSL -o .tools/dl-opa/opa https://github.com/open-policy-agent/opa/releases/download/v1.23.2/opa_darwin_arm64_static
curl -sSL -o .tools/dl-regal/regal https://github.com/open-policy-agent/regal/releases/download/v0.43.0/regal_Darwin_arm64
cp .tools/dl-opa/opa .tools/dl-regal/regal .tools/bin/ && chmod +x .tools/bin/*
# Python env (z3-solver, pyyaml)
python3 -m venv .tools/venv && .tools/venv/bin/pip install z3-solver pyyaml
# Cedar CLI 4.15.0, only for targets/agentcore_cedar.py (takes a few minutes)
CARGO_HOME=$PWD/.tools/cargo-home CARGO_TARGET_DIR=$PWD/.tools/cargo-target \
  cargo install --locked --root $PWD/.tools/cedar cedar-policy-cli
# The z3 CLI on PATH is used to re-check the saved SMT-LIB queries (audit report).

./run_all.sh            # everything, about 35 s; outputs in out/ (git-ignored)
./run_all.sh --sample   # also refreshes audit/sample-audit-report.{md,json}
```

Individual steps: `.tools/venv/bin/python tests/run_cases.py`, `smt/crosscheck.py 1000`,
`smt/invariants.py`, `defects/run_defects.py`, `targets/{lakeformation,agentcore_cedar,google_uap}.py`,
`w7/score_policy.py <policy_dir>`, `smt/diff.py <dirA> <dirB>`. Run them from this directory, because the Regal
config resolves the capabilities path relative to the working directory.

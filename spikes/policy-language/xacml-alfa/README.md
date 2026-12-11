# Spike: XACML 3.0 + ALFA (beads authztools-n1f.5)

Language-evaluation spike for [ADR-0001](../../../docs/adr/0001-source-policy-language.md).
Results and scores: [findings.md](findings.md). Sample audit report: [audit/audit-report.md](audit/audit-report.md).

## Layout

| Path | What |
|---|---|
| `alfa/` | Reference scenario (P1–P8, A0–A4) in ALFA: `attributes.alfa`, `policy.alfa` |
| `xacml/` | XACML 3.0 XML compiled from `alfa/` by a2x (committed so the IR can be reviewed) |
| `pdp/` | Maven pom + `Runner.java`: evaluates XACML XML requests with AuthzForce Core 21.0.1 |
| `smt/xacml_smt.py` | Our Z3 encoder for a restricted XACML 3.0 fragment (reads `xacml/`); `Unsupported` = lint |
| `smt/invariants.py` | Proves I1–I5 (+ I3 relational), dead/redundant rule checks |
| `scripts/` | Scenario data, request generation, case runner, defect runner, audit report |
| `cases/` | Results of the 36 expected-decision cases, SMT cross-check, random differential test |
| `defects/` | Mutated ALFA/XACML for X1–X6 and `results.json` |
| `targets/` | Lake Formation, AgentCore (Cedar), Google UAP translators + I6 checks; output in `targets/out/` |
| `audit/` | G3b audit report (markdown + JSON) |

## Setup (project-local only)

Requires java 21, mvn, cargo, python3.

```bash
cd spikes/policy-language/xacml-alfa
# ALFA compiler a2x 0.1.2 (GPL-3.0; built and run as a tool, not vendored)
mkdir -p downloads/a2x && curl -sL -o downloads/a2x/a2x.tar.gz https://github.com/scsibug/a2x/archive/refs/heads/master.tar.gz
tar -xzf downloads/a2x/a2x.tar.gz -C downloads/a2x
CARGO_HOME=$PWD/.tools/cargo CARGO_TARGET_DIR=$PWD/.tools/a2x-target \
  cargo build --release --manifest-path downloads/a2x/a2x-master/Cargo.toml
# AuthzForce Core (Apache-2.0) into a project-local Maven repo
(cd pdp && mvn -q -Dmaven.repo.local=$PWD/../.tools/m2 dependency:build-classpath -Dmdep.outputFile=$PWD/../.tools/pdp.classpath)
mkdir -p .tools/pdp-classes && javac -d .tools/pdp-classes -cp "$(cat .tools/pdp.classpath)" pdp/src/main/java/Runner.java
# Z3 + PyYAML
python3 -m venv .venv && .venv/bin/pip install z3-solver pyyaml
# Cedar CLI (only for the AgentCore case run)
CARGO_HOME=$PWD/.tools/cargo cargo install --locked cedar-policy-cli --root .tools/cedar
```

## Reproduce

```bash
./run_all.sh          # ~1-2 minutes
```

Steps individually:

```bash
.tools/a2x-target/release/a2x -i alfa -o xacml                       # ALFA -> XACML 3.0
.venv/bin/python scripts/run_cases.py --random 2000                   # 36 cases + SMT cross-check + differential
.venv/bin/python smt/invariants.py --hygiene --json smt/invariants-result.json
.venv/bin/python scripts/run_defects.py                               # X1-X6
.venv/bin/python targets/lakeformation.py                             # LF plan + I6 + Y1/Y2
.venv/bin/python targets/agentcore.py                                 # Cedar + CLI cases + I6 proof + Y3
.venv/bin/python targets/google.py                                    # UAP + untranslatable + I6 proof + Y4/Y5
.venv/bin/python scripts/audit.py                                     # audit/audit-report.{md,json}
```

Versions used: a2x 0.1.2, AuthzForce Core 21.0.1 (latest on Maven Central at run time), z3-solver 5.5.0,
cedar-policy-cli 4.15.0, OpenJDK 21.0.10, Python 3.14.

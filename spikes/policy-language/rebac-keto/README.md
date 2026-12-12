# ReBAC / Ory Keto spike (ADR-0001 revision 1)

Checks two things:

1. Cedar can express Zanzibar-style relationship-based access control
   (ReBAC). SymCC must prove the ReBAC invariants for **every**
   relationship graph.
2. A Cedar source policy can be translated to **Ory Keto**, with
   soundness (I6) proved on a model and checked exhaustively against a
   real Keto server.

Results: [findings.md](findings.md).

## Setup (project-local, no sudo, no Docker)

```bash
cd spikes/policy-language/rebac-keto
# Cedar CLI 4.15.0 + cvc5 1.3.1 are reused from ../cedar/.tools (see ../cedar/README.md)
# Ory Keto v26.2.0 release binary (SQLite build, in-memory DSN)
mkdir -p .tools/dl .tools/bin && cd .tools/dl \
  && curl -sSLfO https://github.com/ory/keto/releases/download/v26.2.0/keto_26.2.0-macOS_sqlite_arm64.tar.gz \
  && curl -sSLfO https://github.com/ory/keto/releases/download/v26.2.0/checksums.txt \
  && grep macOS_sqlite_arm64 checksums.txt | shasum -a 256 -c - \
  && tar xzf keto_26.2.0-macOS_sqlite_arm64.tar.gz && cp keto ../bin/ && cd ../..
#   (sha256 7f327313df7dfa19844d17b775d44703bce4460eb1a05121f77497677da27a45)
```

Only the Python 3 standard library is used.

## Run everything

```bash
./run.sh     # ~2 min; exit 0 iff the reference translation passes everything
```

| Step | Command | Output |
|---|---|---|
| Snapshot | `scripts/gen_entities.py` | `policy/entities.json` |
| 23 expected decisions | `scripts/run_cases.py` | `results/cases.json` |
| RB1–RB7 proofs | `scripts/verify.py` | `results/invariants.json` |
| Source defects S1, S2 | `scripts/verify.py --policies defects/S*/policies.cedar` | stdout |
| Keto translation + I6 proof | `targets/keto/translate.py [--mutate K1..K5]` | `targets/keto/out/` |
| I6 exhaustive vs real Keto | `targets/keto/keto_diff.py` | `results/keto_diff.json` |
| Translator defects K1–K5 | `targets/keto/run_mutants.py` | `results/keto_mutants.json` |

## Layout

| Path | What |
|---|---|
| `policy/schema.cedarschema`, `policy/policies.cedar` | ReBAC source (Zanzibar mapping in the schema header) |
| `scripts/gen_entities.py` | the relationship snapshot, written as Zanzibar tuples |
| `verify/RB*.cedar` | invariant envelopes, the right-hand side of `symcc implies` |
| `targets/keto/out/namespaces.keto.ts` | generated OPL |
| `targets/keto/out/tuples.json` | generated relation tuples |
| `targets/keto/out/keto.yml` | generated config (strict mode, computed `max_read_depth`) |
| `targets/keto/out/keto_model*.cedar`, `model.cedarschema` | Cedar model of the generated Keto configuration, plus the materialisation assumptions (the trust base) |

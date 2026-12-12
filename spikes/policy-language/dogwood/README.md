# Cedar + Dogwood temporal spike (ADR-0001 revision 1)

This spike checks whether the source language can be Cedar plus the
Dogwood temporal extension, used only where temporal properties are
needed. It covers three things:

- **Lowering and SymCC.** Lower the Dogwood source to Cedar and analyse
  it with SymCC. Temporal conditions become free booleans, so results
  hold for any history.
- **Replay.** Replay event traces through the Dogwood reference
  evaluator.
- **Targets without temporal support.** Prove that the fail-closed
  translation for those targets is sound.

Results: [findings.md](findings.md).

## Setup

```bash
cd spikes/policy-language/dogwood
cargo install dogwood-cli@1.2.1 --locked --root .tools   # rustc >= 1.85 (edition 2024); tested with 1.100.1
# Cedar CLI 4.15.0 + cvc5 are reused from ../cedar/.tools
```

## Run

```bash
./run.sh    # exit 0 iff every expected outcome holds
```

| Step | Command | Output |
|---|---|---|
| Validate | `dogwood validate --policy-schema policy/schema.cedarschema policy/policies.dw` | stdout |
| Lower, run SymCC D1–D4, check folding, lint | `scripts/verify.py` | `results/verify.json`, `results/generated/` |
| Replay 7 traces (29 verdicts) | `scripts/replay.py` | `traces/*.log`, `results/replay.json` |
| Seeded defect TP1 | `scripts/replay.py --policies defects/TP1/policies.dw` | must FAIL |

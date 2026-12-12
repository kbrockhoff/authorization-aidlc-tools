# Dogwood lint fixtures

`TP1.dw` is the seeded defect from `spikes/policy-language/dogwood/defects/TP1/`: `tp(t)` outside the `formerly` scope in T2 and T3. It validates and lowers like the reference, but the rate limit trips on the 6th attempt instead of the 4th. Lint must report DW-TP-1 twice.

# ReBAC fixtures (Keto translator)

Copied from `spikes/policy-language/rebac-keto/` so tests do not depend on
the spike directory.

| File | What |
|---|---|
| `schema.cedarschema`, `policies.cedar`, `entities.json` | Zanzibar-style ReBAC source policy and relationship snapshot |
| `spike-out/` | the spike translator's output for these inputs (`targets/keto/out/`). It passed the exhaustive differential check against a live Keto v26.2.0 (0 soundness holes; `max_read_depth` 22). The production translator must produce the same tuples and permit bodies. |
| `rebac.yaml` | userset rewrite declarations. `Folder` has no parent attribute, so lint reports the spike's 9 hand-written folder-to-folder edges as `REBAC-EDGE-UNDECLARED` (see `../rebac-derived/`) |

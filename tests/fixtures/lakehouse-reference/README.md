# lakehouse-reference fixture

The data plane of the reference policy (`tests/fixtures/reference`), unchanged,
with users in shared roles whose attributes arrive as session tags
(authztools-ngl.8). Only `domains` and `clearance` are session tags.

- P4 (regional rows) is a row filter: a mapping has none (lakehouse D6,
  sandbox S8). Tables with a region column are bound to the
  `regulation:regional` label, so mappings leave them out and P4 is folded
  closed.
- P3 (`pii_access`) and P6 (`employment`) read attributes no mapping can
  carry (D7); P5 is a write. All are untranslatable, and `authztools.yaml`
  acknowledges them; without the acknowledgement the verdict fails.

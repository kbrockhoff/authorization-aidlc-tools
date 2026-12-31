# lakehouse-reference fixture

The data plane of the reference policy (`tests/fixtures/reference`), unchanged,
with users in shared roles whose attributes arrive as session tags
(authztools-ngl.8). `domains` and `clearance` drive labels; `employment` is a
condition-only tag (authztools-ngl.15), so P6 becomes mappings that require
`Employment=Employee` for confidential data.

- P4 (regional rows) is a row filter: a mapping has none (lakehouse D6,
  sandbox S8). Tables with a region column are bound to the
  `regulation:regional` label, so mappings leave them out and P4 is folded
  closed.
- P3 (`pii_access`) reads an attribute no mapping can carry (D7); P5 is a
  write. Both are untranslatable, as is P4, and `authztools.yaml`
  acknowledges them; without the acknowledgement the verdict fails.

# lakehouse-encodings fixture

Session-tag encodings for `translate lakehouse-abac` (authztools-ngl.6):

- `domains: Set<Domain>` arrives as tag `Domains`; each closed tag value
  stands for a whole set (`SalesMarketing` -> `[sales, marketing]`).
- `clearance: Long` arrives as tag `Clearance`; its values are the
  `sensitivity` names (`internal` -> 1), so a rank's downward closure
  follows from `classification <= clearance`.
- `region` (a Record) has no encoding: declaring it as a session tag is
  refused, and lint L9 fails a data rule that reads it.

The rules read both tags at once, so every mapping is conditioned on the
other tag (authztools-ngl.5).

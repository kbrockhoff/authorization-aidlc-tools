<!--
Title: Conventional Commit, e.g. `feat(lint): add LAY012 for retired contracts`.
Use `!` after the type/scope for breaking changes. Release notes are generated from it.
-->

## Summary
<!-- What changes and why, in one to three sentences. Link issues with "Closes #123" and beads with "Refs: dptools-xxx". -->

## Changes
<!-- One bullet per user-visible change: commands, flags, rules, schemas, output, docs. -->
-

## Breaking changes
<!-- "None", or what breaks and how users migrate. Changes to commands, flags, JSON output, exit codes, or rule IDs are breaking (spec FR-074). -->
None

## Validation
- [ ] `uv run ruff check .` and `uv run ruff format --check .` pass
- [ ] `uv run pyright` passes
- [ ] `uv run pytest` passes
- [ ] `uv run dpspec lint examples` reports no findings
- [ ] `python tools/vendor_schemas.py` and `python tools/build_strict_schemas.py` pass
- [ ] New or changed lint rules are registered and have a case in `tests/mutation/cases.yaml`
- [ ] `specs/` documents match any change in behavior

<!-- Explain any unchecked box or skipped step, e.g. live tests not run without AWS credentials. -->

## Review notes
<!-- Where to look first, risky areas, trade-offs, follow-ups. "None" if straightforward. -->
None

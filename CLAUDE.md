# Project Instructions for AI Agents

This file provides instructions and context for AI coding agents working on this project.

<!-- BEGIN BEADS INTEGRATION v:1 profile:minimal hash:1105d646 -->
## Beads Issue Tracker

This project uses **bd (beads)** for issue tracking. Run `bd prime` to see full workflow context and commands.

### Quick Reference

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --claim  # Claim work
bd close <id>         # Complete work
```

### Rules

- Use `bd` for ALL task tracking — do NOT use TodoWrite, TaskCreate, or markdown TODO lists
- Run `bd prime` for detailed command reference and session close protocol
- Use `bd remember` for persistent knowledge — do NOT use MEMORY.md files

**Architecture in one line:** issues live in a local Dolt DB; sync uses `refs/dolt/data` on your git remote; `.beads/issues.jsonl` is a passive export. See https://github.com/gastownhall/beads/blob/main/docs/core-concepts/sync-concepts.md for details and anti-patterns.

## Agent Context Profiles

The managed Beads block is task-tracking guidance, not permission to override repository, user, or orchestrator instructions.

- **Conservative (default)**: Use `bd` for task tracking. Do not run git commits, git pushes, or Dolt remote sync unless explicitly asked. At handoff, report changed files, validation, and suggested next commands.
- **Minimal**: Keep tool instruction files as pointers to `bd prime`; use the same conservative git policy unless active instructions say otherwise.
- **Team-maintainer**: Only when the repository explicitly opts in, agents may close beads, run quality gates, commit, and push as part of session close. A current "do not commit" or "do not push" instruction still wins.

## Session Completion

This protocol applies when ending a Beads implementation workflow. It is subordinate to explicit user, repository, and orchestrator instructions.

1. **File issues for remaining work** - Create beads for anything that needs follow-up
2. **Run quality gates** (if code changed) - Tests, linters, builds
3. **Update issue status** - Close finished work, update in-progress items
4. **Handle git/sync by active profile**:
   ```bash
   # Conservative/minimal/default: report status and proposed commands; wait for approval.
   git status

   # Team-maintainer opt-in only, unless current instructions forbid it:
   git pull --rebase
   git push
   git status
   ```
5. **Hand off** - Summarize changes, validation, issue status, and any blocked sync/commit/push step

**Critical rules:**
- Explicit user or orchestrator instructions override this Beads block.
- Do not commit or push without clear authority from the active profile or the current user request.
- If a required sync or push is blocked, stop and report the exact command and error.
<!-- END BEADS INTEGRATION -->


## Build & Test

Python 3.13+, managed with `uv` (ADR-0003). The external analysis tools
are pinned and installed project-locally into `.tools/` (git-ignored):

```bash
tools/install-toolchain      # cedar 4.15.0 (analyze,experimental), cvc5 1.3.1, dogwood 1.2.1, keto 26.2.0, cosign 3.1.6; needs cargo
uv sync                      # Python deps from uv.lock
tools/install-iac            # terraform 1.16.5 for the `iac` tests (cfn-lint is a locked dev dep)
uv run ruff check . && uv run ruff format --check .
uv run pyright               # strict mode
uv run pytest                # tests marked `toolchain` skip if .tools/ is missing
uv run pytest -m toolchain   # only the tests that run the real binaries
uv run authztools toolchain  # check pins; print versions and sha256 digests
```

CI sets `AUTHZTOOLS_REQUIRE_TOOLCHAIN=1`, so missing binaries fail instead
of skipping. After a deliberate pin upgrade, update both
`tools/install-toolchain` and `src/authztools/toolchain/pins.py`, run
`uv run python tests/regenerate_golden.py`, and review the `result`/`argv`
diffs in `tests/golden/`.

## Architecture Overview

`src/authztools/`: `ir` (from Cedar's JSON AST), `lint`, `verify` (SymCC
invariants), `translate/{lakeformation,lakehouse,agentcore,google,keto}`, `report`
(audit report), `cli`. `toolchain` is the **only** module that runs
`cedar`, `cvc5`, `dogwood`, `keto` or `cosign`. It checks versions at startup, returns
typed results, and fails closed: unrecognised output is `error`, never a
pass. `cedar symcc` exits 0 on DOES NOT HOLD, so results are classified
by output. `spikes/` is evidence only; production code never imports it.

## Conventions & Patterns

- No subprocess calls outside `authztools.toolchain`. A new tool
  invocation gets a parser plus a golden case in `tests/golden_cases.py`.
- Test fixtures live in `tests/fixtures/` (copies of the spike reference
  policy), not in `spikes/`.
- Commit messages follow Conventional Commits; release-please derives
  versions and `CHANGELOG.md` from them. Never edit the version in
  `pyproject.toml` or `.release-please-manifest.json` by hand.

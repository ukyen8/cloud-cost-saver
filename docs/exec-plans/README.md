# Execution Plans & Work Records (`docs/exec-plans/`)

This directory tracks active implementation plans and historical records of completed work so agent sessions maintain continuity without bloating `AGENTS.md` or leaving dead checkboxes in `ROADMAP.md`.

## Lifecycle

1. **Pick a story** from [`docs/ROADMAP.md`](../ROADMAP.md).
2. **Draft an active plan** in `docs/exec-plans/active/YYYY-MM-DD-<slug>.md` before making multi-file changes. Keep it self-contained so a fresh session can resume from that file alone.
3. **Update decisions & progress** in place while implementing and running quality gates.
4. **Close the loop** once tests, `clippy`, and `fmt` pass:
   - Move the file from `active/` to `completed/`.
   - Remove the finished story from `ROADMAP.md`.

## Plan / Work Record Template

```markdown
# <Story Title>

- **Status:** Active | Completed (YYYY-MM-DD)
- **Goal:** One-sentence outcome and user problem solved.

## Key Design Decisions
- Why this approach was chosen and any trade-offs or edge cases handled.

## Changes & Files Touched
- `src/...` — summary of structural changes.

## Verification
- Commands and test cases confirming completion.
```

---
name: shipguard
description: Pre-launch security, secret-leak, anti-slop, and GitHub readiness auditor. Run before committing, opening a PR, or shipping an app to verify no hardcoded secrets, unsafe patterns, AI placeholder text, or missing repo files remain.
---

# ShipGuard Agent Skill

Use ShipGuard whenever you finish implementing a feature, prepare a repository for GitHub, or want to audit a codebase before release.

## Commands

- Quick terminal audit:
  ```bash
  python -m shipguard scan .
  ```
- Strict CI gate (fails on critical/high issues):
  ```bash
  python -m shipguard scan . --fail-on high
  ```
- Safe auto-fixes (`.gitignore`, `.env.example`, `LICENSE`):
  ```bash
  python -m shipguard fix .
  ```
- MCP server mode:
  ```bash
  python -m shipguard mcp
  ```

## Workflow

1. Run `scan_repository` (via MCP) or `python -m shipguard scan . --json` before declaring a project complete.
2. Fix all `critical` and `high` findings first (never leave hardcoded secrets, `shell=True`, SQL interpolation, or exposed `.env` files).
3. Run `apply_safe_fixes` if `.gitignore`, `.env.example`, or `LICENSE` is missing.
4. Re-run `scan_repository` until Launch Readiness is Grade `A` or `A+`.

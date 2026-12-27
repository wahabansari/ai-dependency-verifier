# Changelog

## 0.2.0 (unreleased)

- Added: `add`, `fix`, `mcp`, `scan --changed-only`, GitHub Action, pnpm/yarn lockfiles, `--use-npmrc`, `--verify-provenance`, basic PyPI `verify`, new-release cooldown and license policy.
- Changed: `guard` also checks `package.json` edits; `init` has `--mcp`.
- **Breaking:** requires Node.js 22.22.2+, 24.15+ or 26+ (needed by `sigstore` 5).

See [docs/features.md](docs/features.md).

## 0.1.0

First version.

- `depverify verify`, `depverify scan`, `depverify doctor`.
- npm registry metadata, version/dist-tag/range resolution, registry signature verification (ECDSA), tarball integrity (SRI) and bounded in-memory archive inspection.
- OSV.dev advisories for the full lockfile graph (lockfile v1/v2/v3).
- Static import/export compatibility checks (TypeScript declarations + runtime export analysis).
- Install-script and manifest-confusion heuristics, typosquat heuristic.
- Alternatives and package health (`--alternatives`): age, maintenance, advisories, transparent score, verdicts, same-package upgrade advice.
- AI-assistant integration: `depverify guard` (Claude Code PreToolUse hook) and `depverify init` (hook, skill, CLAUDE.md/AGENTS.md/Cursor/Copilot instructions, CI workflow).
- Deterministic policy engine, `.depverifyrc.json`, terminal / JSON / SARIF 2.1.0 reports, local cache and offline mode.

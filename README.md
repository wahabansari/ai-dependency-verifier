# AI Dependency Verifier (`depverify`)

A deterministic command-line tool that verifies npm packages **before** you install or use them, aimed at dependencies recommended by AI coding assistants (Claude Code, Cursor, Copilot, ...).

AI assistants sometimes suggest packages or versions that do not exist, imports that the package does not export, outdated APIs, or dependencies with known advisories. `depverify` is a verification layer between "the AI wrote it" and `npm install`.

- No AI/LLM calls, no API keys, no account, no backend, no database server. Every decision is made by deterministic rules.
- Read-only by default. It never runs package code. Only `add` and `fix --write` install (with lifecycle scripts disabled).
- npm (public or private via `--use-npmrc`); basic PyPI checks.
- New in 0.2.0: `add`, `fix`, `mcp`, changed-only scans, a GitHub Action, pnpm/yarn lockfiles, license and new-release policy, provenance verification. See [docs/features.md](docs/features.md).

> `depverify` reduces risk; it does **not** prove a package is safe. See [limitations](docs/limitations.md).

## What it checks

| Check                       | How                                                                                                 |
| --------------------------- | --------------------------------------------------------------------------------------------------- |
| Package exists              | npm registry `GET /{name}` (404 → BLOCK)                                                            |
| Version exists / resolution | exact versions, ranges, dist-tags; tells you which version was chosen and how                       |
| Deprecation                 | registry metadata                                                                                   |
| Tarball integrity           | SHA-512 (or legacy SHA-1) SRI of the downloaded tarball vs. registry metadata                       |
| Registry signature          | ECDSA signature over `name@version:integrity` verified with the registry's published keys           |
| Provenance                  | reported as `PRESENT_NOT_VERIFIED` or `NOT_AVAILABLE` (the Sigstore bundle is **not** verified)     |
| Archive safety              | bounded, in-memory inspection; path traversal, absolute paths, links, size/file-count limits        |
| Install scripts             | lists `preinstall`/`install`/`postinstall`/`prepare`/...; heuristic flags (labelled as heuristics)  |
| Manifest confusion          | registry manifest vs. the `package.json` inside the tarball                                         |
| Imports / API               | do `import { x } from "pkg"`, `require`, `import()` and subpaths exist in the real package version? |
| Known vulnerabilities       | OSV.dev batch query for the whole lockfile graph (transitive included)                              |
| Identity heuristics         | possible typosquats of popular package names (warning only)                                         |

## Requirements

Node.js **22.22.2+, 24.15+ or 26+**.

## Install

**A. From source (development)**

```bash
git clone <repository-url>
cd ai-dependency-verifier
npm ci --ignore-scripts
npm run build
npm link
depverify --help
depverify doctor
depverify verify lodash@4.17.21
```

**B. From npm (after the package is published)**

```bash
npm install -g ai-dependency-verifier   # final name must be confirmed at publish time
depverify verify express@4.21.2
depverify scan
```

**C. Without installing globally**

```bash
npx --yes ai-dependency-verifier scan
# or as a dev dependency of a project
npm install -D ai-dependency-verifier
npx depverify scan
```

Method C (`npx`) or a dev dependency is recommended for most developers: the version is pinned per project.

## Usage

```bash
# one or more packages (scoped, exact, range, dist-tag)
depverify verify lodash@4.17.21
depverify verify @scope/package@1.2.0
depverify verify "react@^19" next-pkg@latest

# check AI-generated imports against the real package version
depverify verify zod@3.23.8 --code-file ./src/example.ts
depverify verify react@19.0.0 --source ./src

# scan a project (package.json, package-lock.json v1/v2/v3, source imports)
depverify scan
depverify scan --cwd ./my-project --format json --output report.json
depverify scan --format sarif --output report.sarif

# set up AI-assistant integration (dry run; add --write to apply)
depverify init --claude

# offline (cache only), environment check
depverify scan --offline
depverify doctor
```

Quote ranges in shells that treat `^` or `*` specially (`cmd.exe`, zsh globbing).

### Options

| Option                             | Meaning                                                                       |
| ---------------------------------- | ----------------------------------------------------------------------------- |
| `--cwd <dir>`                      | project directory (default: current directory)                                |
| `--format <terminal\|json\|sarif>` | report format (default `terminal`)                                            |
| `--output <file>`                  | write the report to a file (the directory must exist)                         |
| `--source <path>`                  | file or directory whose imports are checked (`scan`: defaults to the project) |
| `--code-file <file>`               | a single code file whose imports are checked                                  |
| `--offline`                        | use only cached data; no network                                              |
| `--no-cache`                       | neither read nor write the cache                                              |
| `--verbose`                        | also show PASS findings and debug output on stderr                            |
| `--quiet`                          | suppress progress and notices                                                 |
| `--timeout <seconds>`              | per-request timeout (1-300, default 15)                                       |
| `--max-concurrency <n>`            | parallel requests (1-32, default 6)                                           |
| `--fail-on <block\|warn\|unknown>` | lowest status that makes the run fail (default `block`)                       |

### Exit codes

| Code | Meaning                                                                   |
| ---- | ------------------------------------------------------------------------- |
| 0    | completed, nothing at/above `--fail-on`                                   |
| 1    | completed with findings at/above `--fail-on` (default: one or more BLOCK) |
| 2    | invalid arguments, project files or configuration                         |
| 3    | an external service was unavailable, so the scan is incomplete            |
| 4    | unexpected internal error                                                 |

`guard` uses its own protocol (the Claude Code hook contract): 0 allow, 2 deny, 1 the guard itself failed (non-blocking, fails open).

Offline mode is an explicit choice, so uncached checks are UNKNOWN (result `INCOMPLETE`) but exit 0 unless you pass `--fail-on unknown`.

### Reading the report

Statuses: `PASS` (checks completed, nothing blocking), `WARN` (manual review), `BLOCK` (verified problem), `UNKNOWN` (evidence could not be established), `SKIPPED` (not applicable/unsupported, e.g. git dependency).
The final result is `PASSED`, `WARNINGS`, `BLOCKED` or **`INCOMPLETE`**. `UNKNOWN` is never turned into `PASS`: a run with UNKNOWN items is reported as INCOMPLETE. Every finding carries evidence, its source and a timestamp. There is deliberately no single "security score".

Details: [docs/usage.md](docs/usage.md), [docs/cli-reference.md](docs/cli-reference.md), [docs/verification-rules.md](docs/verification-rules.md).

### Alternatives and package health

`verify` and `scan` also show how old a package is, when it was last released, which advisories affect it, and which similar package looks healthiest, with a transparent 0-100 score and a verdict (`KEEP`, `CONSIDER`, `REPLACE`). This is advisory only and never changes the exit code. Details and limits: [docs/alternatives.md](docs/alternatives.md).

```bash
depverify verify request@2.88.2
depverify scan --alternatives always
```

### Using it with AI assistants

`depverify` does not run inside the AI; the assistant (or its hook) calls it. `depverify init` sets this up and `depverify guard` is the hook that refuses installs of packages that fail verification:

```bash
depverify init --claude --agents --cursor --copilot --ci     # dry run
depverify init --claude --write                              # apply: hook + skill + CLAUDE.md block
depverify guard --command "npm install some-invented-package"; echo $?   # 2 = denied
```

Read [docs/ai-integration.md](docs/ai-integration.md) for what is enforced, what is not, and what was and was not tested.

### Policy file (`.depverifyrc.json`)

```json
{
  "policy": {
    "vulnBlockSeverity": "high",
    "allowScripts": ["esbuild"],
    "missingProvenance": "warn"
  }
}
```

Strictness is configurable. Confirmed failures (missing package/version, integrity mismatch, invalid signature, unsafe archive, incompatible import) can **not** be weakened by the policy file. See [docs/verification-rules.md](docs/verification-rules.md).

## Privacy and network

Only public package names/versions are sent. Your source code, paths and environment are never uploaded. Full list in [docs/security-model.md](docs/security-model.md#outbound-network-connections):

- `registry.npmjs.org` (metadata, signing keys, tarballs)
- `api.osv.dev` (package name + version, advisory ids)
- `registry.npmjs.org` also serves search and full metadata (release dates) for the alternatives feature
- `api.npmjs.org` (weekly downloads: typosquat-suspect names and alternatives comparison)

## Cache

Metadata, advisories and signing keys are cached under the OS cache directory (`%LOCALAPPDATA%\depverify\cache`, `~/Library/Caches/depverify`, or `$XDG_CACHE_HOME/depverify`; override with `DEPVERIFY_CACHE_DIR`). Default TTL is one hour (`cacheTtlSeconds` in the policy file). Writes are atomic, corrupted entries are discarded, `--no-cache` bypasses it, `--offline` reads it ignoring TTL. Tarballs are not cached.

## Troubleshooting

See [docs/troubleshooting.md](docs/troubleshooting.md).

## Development

```bash
npm ci --ignore-scripts
npm run lint && npm run format && npm run typecheck
npm test                 # unit + integration + e2e, fully mocked, no network
npm run test:coverage
npm run test:smoke       # builds, packs, installs into a clean project, uses the real network
```

Architecture: [docs/architecture.md](docs/architecture.md). Testing: [docs/testing.md](docs/testing.md).

## Contributing

Issues and pull requests are welcome. Please keep the core deterministic (no LLM calls), add tests with every change, never execute scanned package code, and document every option you add.

## License

Apache-2.0 (see [LICENSE](LICENSE))

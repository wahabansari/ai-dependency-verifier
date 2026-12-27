# depverify

**Check a package before you install it.**

AI coding assistants sometimes suggest packages that do not exist, versions that were never published, or functions a library does not have. Attackers can register those invented names and fill them with harmful code. `depverify` checks every suggestion against the real registry and security data, and tells you whether it is safe to go ahead.

- **No AI, no API key, no account.** Results come from fixed rules and public data.
- **Safe to run.** It never executes package code. Your project changes only when you ask for it (`add`, `fix --write`, `init --write`).
- **Honest.** If something cannot be checked, it says `UNKNOWN`. It never counts that as a pass.

## What's new

### 0.2.0

- **Install safely:** `depverify add <package>` checks a package first, then installs the exact version it checked.
- **Fix vulnerabilities:** `depverify fix` shows safe upgrades; `--write` applies them.
- **For AI assistants:** an MCP server (`depverify mcp`), and the guard now also checks edits to `package.json`.
- **For teams:** a GitHub Action, `scan --changed-only`, license rules, and warnings for very new releases.
- **More projects:** pnpm and yarn lockfiles, private registries, and basic Python (PyPI) checks.
- **Stronger proof:** `--verify-provenance` confirms where a package was built.

**Before you upgrade:** 0.2.0 needs Node.js 22.22.2+, 24.15+ or 26+.

### 0.1.0

First release: `verify`, `scan`, `doctor`, `guard` and `init`.

## Quick start

You need Node.js **22.22.2+, 24.15+ or 26+**.

```bash
npm install -g ai-dependency-verifier
depverify verify express
```

The package is called `ai-dependency-verifier`; the command is `depverify`.

To try it without installing:

```bash
npx ai-dependency-verifier verify express
```

## Example

```bash
depverify verify totally-made-up-pkg-qx91
```

```text
[BLOCK] Package Existence

Package: totally-made-up-pkg-qx91

Finding:
The npm registry did not return this package (HTTP 404). It may be
hallucinated, misspelled, or unpublished.

Recommendation:
Do not install. Check the exact name; AI assistants sometimes invent package
names.

FINAL RESULT: BLOCKED
```

## Understanding the result

| Result       | What it means                      | What to do                     |
| ------------ | ---------------------------------- | ------------------------------ |
| `PASSED`     | No problem found by the checks     | Go ahead                       |
| `WARNINGS`   | Something deserves a look          | Read the warnings, then decide |
| `BLOCKED`    | A confirmed problem                | Do not install                 |
| `INCOMPLETE` | Some checks could not be completed | Run again, or check by hand    |

A pass lowers your risk. It does **not** prove that a package is safe.

## Everyday tasks

| I want to...                                    | Command                                       |
| ----------------------------------------------- | --------------------------------------------- |
| Check a package                                 | `depverify verify zod`                        |
| Check a specific version                        | `depverify verify zod@3.23.8`                 |
| Check my whole project                          | `depverify scan`                              |
| Check only what I changed since the last commit | `depverify scan --changed-only`               |
| Check a package, then install it                | `depverify add zod`                           |
| See which vulnerable packages can be upgraded   | `depverify fix`                               |
| Apply the safe upgrades                         | `depverify fix --write`                       |
| Check that AI-written imports really exist      | `depverify verify zod --code-file src/app.ts` |
| Check a Python package                          | `depverify verify pypi:requests`              |
| Test my setup                                   | `depverify doctor`                            |

### Installing with `add` and `fix`

- `add` installs the exact version it verified. It refuses blocked packages. If there are warnings, it asks you to repeat the command with `--yes`.
- `fix` only shows a plan. `fix --write` applies upgrades within the same major version; add `--allow-major` for larger jumps.
- Both use npm, pnpm or yarn, based on your lockfile.
- Install scripts are switched off for safety. Some packages need them: use `add --run-scripts`.

## What gets checked

- **Does it exist?** The package and the version you asked for.
- **Is it what the registry published?** File checksum, registry signature and, optionally, build provenance.
- **Is it known to be vulnerable?** Advisories from [OSV.dev](https://osv.dev), including your indirect dependencies.
- **Is it suspicious?** Very new releases, names that imitate popular packages, install scripts, unsafe archive contents.
- **Does your code match it?** Imports and functions that the package does not actually provide.
- **Is it a good choice?** Age, maintenance, license, deprecation, and healthier alternatives.

`scan` understands `package-lock.json`, `pnpm-lock.yaml` and `yarn.lock`.

## Use it with AI assistants

`depverify` can stop an assistant from installing a bad package. Install it globally first, then run this in your project:

```bash
depverify init --claude          # preview the changes
depverify init --claude --write  # apply them
```

For Claude Code this adds a hook that checks install commands and `package.json` edits, and blocks the ones that fail.

Other options: `--cursor`, `--copilot`, `--agents` (instruction files), `--ci` (GitHub workflow), `--mcp` (MCP server) and `--all`.

The **MCP server** (`depverify mcp`) lets an assistant check packages, scan a project and plan fixes. It cannot change anything.

Details and limits: [AI integration](docs/ai-integration.md).

## Use it in CI

```yaml
permissions:
  contents: read
  pull-requests: write # needed only for comments
steps:
  - uses: actions/checkout@v4
    with: { fetch-depth: 0 }
  - uses: wahabansari/ai-dependency-verifier@Master
    with: { comment: 'true' }
```

On a pull request this checks only the dependencies that changed.

## Settings

Create `.depverifyrc.json` in your project to make the rules stricter or looser:

```json
{
  "policy": {
    "vulnBlockSeverity": "high",
    "minVersionAgeDays": 7,
    "cooldownAction": "block",
    "blockedLicenses": ["GPL-3.0-only", "AGPL-3.0-only"],
    "licenseAction": "block",
    "allowScripts": ["esbuild"]
  }
}
```

| Setting                              | Meaning                                                   |
| ------------------------------------ | --------------------------------------------------------- |
| `vulnBlockSeverity`                  | Lowest advisory severity that blocks (default `critical`) |
| `minPackageAgeDays`                  | Warn if the package is newer than this (default 30)       |
| `minVersionAgeDays`                  | Warn if the version is newer than this (default 3)        |
| `cooldownAction`                     | `warn` or `block` for new releases                        |
| `blockedLicenses`, `allowedLicenses` | License ids to refuse, or the only ones to accept         |
| `licenseAction`                      | `warn` or `block`                                         |
| `allowScripts`                       | Packages whose install scripts you accept                 |

Confirmed failures, such as a missing package or a checksum mismatch, cannot be switched off. All settings: [verification rules](docs/verification-rules.md).

## Useful options

| Option                                 | Meaning                                              |
| -------------------------------------- | ---------------------------------------------------- |
| `--verbose`                            | Show passed checks too                               |
| `--format <terminal\|json\|sarif>`     | Choose the report format                             |
| `--output <file>`                      | Save the report to a file                            |
| `--fail-on <block\|warn\|unknown>`     | Choose what makes the command fail (default `block`) |
| `--verify-provenance`                  | Cryptographically verify where the package was built |
| `--use-npmrc`                          | Use your private registries from `.npmrc`            |
| `--alternatives <auto\|always\|never>` | Control the suggestions for other packages           |
| `--offline`                            | Use only cached data                                 |

Full list: [CLI reference](docs/cli-reference.md).

**Exit codes** (for scripts): `0` passed, `1` problems found, `2` wrong usage or configuration, `3` a service was unreachable, `4` unexpected error.

## Privacy

Your source code, file paths and environment are never uploaded. `depverify` sends package names and versions to the npm registry and OSV.dev. Some features also contact the npm downloads service, PyPI, or the Sigstore trust server.

With `--use-npmrc`, names of private packages are not sent to OSV, and your token goes only to the registry it belongs to. Only use this option in projects you trust. Full list: [security model](docs/security-model.md).

## Limits

- It is not a malware scanner. It does not run or analyse package behaviour.
- "No advisories" means none are known today.
- Python support is basic: existence, version, yanked status, age and advisories.
- `add` checks the packages you name. Run `depverify scan` afterwards to check what they pulled in.

More: [limitations](docs/limitations.md).

## More documentation

[Installation](docs/installation.md) · [Usage](docs/usage.md) · [New features](docs/features.md) · [Alternatives](docs/alternatives.md) · [Troubleshooting](docs/troubleshooting.md) · [Architecture](docs/architecture.md) · [Testing](docs/testing.md) · [Changelog](CHANGELOG.md)

## Contributing

Issues and pull requests are welcome.

```bash
git clone https://github.com/wahabansari/ai-dependency-verifier.git
cd ai-dependency-verifier
npm ci --ignore-scripts
npm run build
npm test
```

Please keep checks deterministic, add tests with every change, and never execute the code of a scanned package.

## License

[Apache-2.0](LICENSE)

# Features added in 0.2.0

## New-release cooldown

`identity.new-package` warns when a package was created less than `minPackageAgeDays` (30) ago; `version.too-new` when the version was published less than `minVersionAgeDays` (3) ago. `cooldownAction: "block"` turns both into BLOCK.

## License policy

`blockedLicenses` / `allowedLicenses` are SPDX ids, evaluated through `OR`, `AND` and `WITH`. Both are empty by default. A denial is WARN; `licenseAction: "block"` makes it BLOCK.

```json
{ "policy": { "blockedLicenses": ["GPL-3.0-only", "AGPL-3.0-only"], "licenseAction": "block" } }
```

## pnpm and yarn lockfiles

`scan` reads `package-lock.json`, else `pnpm-lock.yaml` (lockfile 5 to 9), else `yarn.lock` (classic and berry). Only the root importer is treated as direct. yarn berry checksums are not registry integrity values, so no lockfile integrity comparison is made for berry.

## Changed-only scan

```bash
depverify scan --changed-only                  # against HEAD
depverify scan --changed-only --base origin/main
```

Needs git and the base ref (`fetch-depth: 0` in CI). Unchanged dependencies are **not** checked, and the report says so.

## GitHub Action

```yaml
permissions:
  contents: read
  pull-requests: write # only for comment: true
steps:
  - uses: actions/checkout@v4
    with: { fetch-depth: 0 }
  - uses: wahabansari/ai-dependency-verifier@Master
    with: { comment: 'true' }
```

It runs the npm package, so it needs 0.2.0 or newer to be published. A pull request can change `.depverifyrc.json` and so weaken configurable rules; review changes to that file. Comments are not possible on pull requests from forks with the default token. The action has not been run on GitHub yet.

## add

```bash
depverify add zod            # verify, then install the exact verified version
depverify add -D vitest --dry-run
```

This command, and `fix --write`, are the only ones that install. Lifecycle scripts are disabled unless you pass `--run-scripts` (some packages need them to work). BLOCK findings always refuse; warnings or incomplete checks need `--yes`. npm, pnpm or yarn is chosen by the lockfile (tested with npm only). Only the named packages are verified, not the transitive dependencies the package manager will resolve: run `depverify scan` afterwards. Aliases and PyPI specs are refused.

## fix

```bash
depverify fix                        # plan only
depverify fix --write                # direct, same-major upgrades
depverify fix --write --allow-major
```

Targets are verified before installing. Transitive vulnerabilities are listed but not changed. It tries a few candidate versions, so "no version found" does not prove none exists.

## guard: package.json edits

The hook now also checks `Edit`, `Write` and `MultiEdit` calls that add or change a dependency in `package.json`. Re-run `depverify init --claude --write` to widen a 0.1.0 matcher.

## MCP server

```bash
depverify init --mcp --write   # adds "depverify" to .mcp.json
```

`depverify mcp` speaks JSON-RPC over stdio and offers the read-only tools `verify_packages`, `scan_project` and `plan_fixes`. Tested with scripted messages, not inside a live assistant.

## Private registries

`--use-npmrc` reads `registry` and `@scope:registry` (HTTPS only) from your `~/.npmrc` and the project's `.npmrc`. Tokens (`_authToken`, `_auth`) and `${ENV}` expansion are taken **only from your user file**, and sent only to the matching host and path. Not tested against a real private registry.

- A project `.npmrc` can point verification at any registry (npm would install from it too). Do not use the flag on a repository you do not trust.
- Names of packages from a non-public registry are not sent to OSV or the downloads service. Their advisories are reported `UNKNOWN`. This includes public packages served through a mirror.

## Provenance verification

`--verify-provenance` verifies the SLSA attestation with [sigstore](https://www.npmjs.com/package/sigstore) and checks that the signed subject matches the package, version and tarball sha512. The report shows the signer workflow and issuer: check that it is the repository you expect. A valid attestation says where a package was built, not that it is safe. It contacts `tuf-repo-cdn.sigstore.dev` for the trust root. Failure to run is `UNKNOWN`; a failed signature or subject is BLOCK.

## PyPI (basic)

```bash
depverify verify pypi:requests==2.32.3
```

Checks existence, version, yanked, release age and OSV advisories. No files are downloaded: no integrity, signature, license, dependency or import checks, and no `scan` of Python projects. Exact versions only.

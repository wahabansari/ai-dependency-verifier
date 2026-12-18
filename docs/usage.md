# Usage

## verify

```bash
depverify verify lodash@4.17.21
depverify verify "ms@^2" react@next
depverify verify mylodash@npm:lodash@4.17.21    # npm alias → verifies "lodash"
depverify verify zod@3.23.8 --code-file ./gen.ts
depverify verify react@19.0.0 --source ./src
```

Ranges and dist-tags are resolved to a concrete version and the report shows requested/resolved/method. git/file/workspace/URL specs are `SKIPPED` ("not verified through the public registry").

With `--code-file`/`--source`, only imports of the package(s) you named are checked; `node_modules`, `dist`, `build`, hidden folders and `.d.ts` files are skipped.

## scan

```bash
depverify scan
depverify scan --cwd ./my-project --source ./my-project/src
```

- Needs `package.json`. Without `package-lock.json` you get a `lock.missing` warning and only direct dependencies (resolved from ranges _today_) are checked.
- With a lockfile (v1, v2, v3): vulnerabilities for the **whole** resolved graph; detailed checks for direct dependencies at the **locked** version.
- Source imports of packages that are not declared dependencies are reported; names that do not exist in the registry are BLOCK (likely hallucinated).
- tsconfig `paths` aliases and relative/builtin imports are ignored.
- Tarballs of direct dependencies are downloaded only if your source imports them or they have install scripts.

## doctor

Prints Node version, tool version, registry/OSV reachability, cache status and project files. Exit 2 for environment problems, 3 for unreachable services.

## CI example

```yaml
- run: npx --yes ai-dependency-verifier scan --format sarif --output depverify.sarif
```

Exit code 1 fails the job on BLOCK; add `--fail-on warn` to be stricter.

# Verification rules

Default status/severity per rule. "Policy" shows what `.depverifyrc.json` can change. Rules marked **fixed** are never weakened.

| Rule                                                           | Default                                                                | Policy                                                         | Meaning                                                                  |
| -------------------------------------------------------------- | ---------------------------------------------------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------ |
| `package.not-found`                                            | BLOCK critical                                                         | fixed                                                          | registry returned 404                                                    |
| `version.invalid` / `version.missing`                          | BLOCK high                                                             | fixed                                                          | bad semver / version not published / no range or dist-tag match          |
| `version.resolved`                                             | PASS                                                                   |                                                                | shows requested, resolved, method                                        |
| `version.deprecated`                                           | WARN medium                                                            |                                                                | deprecated by maintainers                                                |
| `integrity.mismatch`                                           | BLOCK critical                                                         | fixed                                                          | tarball bytes (or lockfile integrity) differ from registry               |
| `integrity.verified`                                           | PASS                                                                   |                                                                | SHA-512 (or legacy SHA-1) matches                                        |
| `integrity.missing`                                            | UNKNOWN medium                                                         |                                                                | no/malformed integrity advertised                                        |
| `signature.verified` / `signature.invalid`                     | PASS / BLOCK critical                                                  | invalid is fixed                                               | ECDSA registry signature                                                 |
| `signature.unknown` / `signature.missing`                      | UNKNOWN / SKIPPED                                                      |                                                                | key unknown / none published                                             |
| `provenance.present`                                           | PASS info                                                              |                                                                | attestation advertised, **not verified**                                 |
| `provenance.missing`                                           | SKIPPED info                                                           | `missingProvenance: warn`                                      | none advertised                                                          |
| `tarball.unsafe`                                               | BLOCK                                                                  | fixed                                                          | traversal/absolute path, non-registry host, non-HTTPS, size/count limits |
| `tarball.link`                                                 | WARN medium                                                            |                                                                | symlink/hardlink/special entry (never created on disk)                   |
| `tarball.invalid` / `tarball.truncated`                        | BLOCK / UNKNOWN (incomplete)                                           |                                                                | corrupt gzip/tar / cut-off transfer                                      |
| `manifest.confusion`                                           | WARN high                                                              |                                                                | registry manifest differs from tarball `package.json`                    |
| `scripts.lifecycle`                                            | WARN medium (PASS if only publish-time scripts)                        | `lifecycleScripts: info`, `allowScripts`                       | shows the exact script text                                              |
| `scripts.suspicious`                                           | WARN high                                                              | `suspiciousScripts: block`, `allowScripts`                     | heuristic patterns (see below)                                           |
| `identity.typosquat`                                           | WARN medium                                                            | `typosquat: info`                                              | heuristic name similarity to a popular package                           |
| `import.compatible` / `import.incompatible` / `import.unknown` | PASS / BLOCK high / UNKNOWN                                            | incompatible is fixed                                          | static import/export check, with file:line                               |
| `import.dynamic`                                               | UNKNOWN info                                                           |                                                                | non-literal specifier                                                    |
| `import.undeclared`                                            | WARN medium                                                            | `undeclaredImport: block`                                      | imported but not in package.json                                         |
| `vuln.advisory`                                                | BLOCK if severity ≥ `vulnBlockSeverity` (default `critical`) else WARN | `vulnBlockSeverity`, `unknownSeverityVuln`, `ignoreAdvisories` | OSV advisory                                                             |
| `vuln.scan`                                                    | PASS info                                                              |                                                                | what was queried and when                                                |
| `lock.missing` / `lock.mismatch`                               | WARN medium                                                            |                                                                | lockfile absent / disagrees with package.json                            |
| `spec.unsupported`                                             | SKIPPED                                                                |                                                                | git/file/workspace/URL dependency                                        |
| `service.unavailable` / `service.offline-miss`                 | UNKNOWN (incomplete)                                                   |                                                                | HTTP 429/5xx, network, invalid response / offline cache miss             |

## Rules added in 0.2.0

| Rule                    | Result                 | Policy                                                |
| ----------------------- | ---------------------- | ----------------------------------------------------- |
| `identity.new-package`  | WARN high              | `minPackageAgeDays`, `cooldownAction`                 |
| `version.too-new`       | WARN medium            | `minVersionAgeDays`, `cooldownAction`                 |
| `license.denied`        | WARN medium            | `allowedLicenses`, `blockedLicenses`, `licenseAction` |
| `provenance.verified`   | PASS                   | only with `--verify-provenance`                       |
| `provenance.invalid`    | BLOCK critical (fixed) | only with `--verify-provenance`                       |
| `provenance.unverified` | UNKNOWN                | only with `--verify-provenance`                       |
| `vuln.skipped-private`  | UNKNOWN                | only with `--use-npmrc`                               |
| `version.yanked`        | WARN high              | PyPI only                                             |

## Policy file keys

`vulnBlockSeverity` (`critical|high|moderate|low|none`), `unknownSeverityVuln` (`warn|block`), `lifecycleScripts` (`warn|info`), `suspiciousScripts` (`warn|block`), `missingProvenance` (`info|warn`), `typosquat` (`warn|info`), `undeclaredImport` (`warn|block`), `allowScripts` (package names), `ignoreAdvisories` (OSV/GHSA/CVE ids; still listed as suppressed), `popularPackages` (extra typosquat references), `cacheTtlSeconds`. Unknown keys are rejected (exit 2).

## Severity of advisories

`database_specific.severity` from OSV when present, otherwise the CVSS v3 base score computed from the vector (v4 vectors are not scored → severity `unknown`).

## Import compatibility

- Resolves the subpath with Node's `exports` rules (conditions `node`, `import`/`require`, `module-sync`, `default`), or `main`/files without `exports`.
- Symbols: bundled `.d.ts` analysed with an in-memory TypeScript program (follows relative re-exports, `export *`, `export =`), plus a static analysis of the runtime JS (ESM exports, `exports.x`, `module.exports = {…}`, `Object.defineProperty`, relative re-exports).
- `COMPATIBLE` if either source shows the symbol. `INCOMPATIBLE` if the package's own declarations are complete and lack it (runtime analysis does not contradict), or the subpath is not exported. Everything else is `UNKNOWN` (e.g. unresolvable `export * from "other"`, dynamic `module.exports`, ESM-only package loaded with `require`).

## Script heuristics

Pattern ids: `pipe-to-shell`, `network-download`, `powershell-encoded`, `base64-exec`, `eval`, `node-eval`, `child-process`, `env-secrets`, `sensitive-paths`, `system-modify`, `hex-obfuscation`. Applied to `preinstall/install/postinstall` text and to files they run with `node <file>`. Heuristic only: false positives (native build tools) and false negatives (obfuscation) are expected.

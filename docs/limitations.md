# Limitations

- No Git/file/URL/workspace dependencies (reported `SKIPPED`). Private registries need `--use-npmrc`; PyPI checks are basic. See [features.md](features.md).
- A scan is not malware analysis. Script heuristics are regexes; obfuscated payloads inside regular package files are out of scope.
- Provenance (Sigstore) is advertised-only; `npm audit signatures` is not run (it needs installed dependencies and this tool never installs).
- Import checks are static. Dynamic `module.exports`, generated files, declaration merging via other packages, `typesVersions` ranges beyond a "latest TypeScript" assumption, and conditional exports with custom conditions yield `UNKNOWN`. Types from `@types/*` packages are not consulted.
- `require()` of ESM-only packages is `UNKNOWN` (depends on Node ≥ 22.12 and top-level await).
- CVSS v4 vectors are not scored (severity `unknown`).
- Transitive dependencies get advisory checks only (no tarball inspection) by default.
- OSV coverage and freshness are those of OSV.dev; npm download counts are only used for typosquat context.
- Windows paths in `location` are reported as given for files outside `--cwd`.
- Tarballs are held in memory while analysed; extremely large packages hit the documented limits and are BLOCKed.
- Declaration files from a hostile package are parsed by the TypeScript compiler in-process; size limits bound the work, but there is no per-file CPU time limit.
- Alternatives are found by keyword search and ranked by public metadata: not guaranteed drop-in replacements, no API-compatibility or migration-effort analysis. See [alternatives.md](alternatives.md).
- `guard` sees shell commands only (not direct edits of package.json) and was tested with simulated hook payloads, not inside live assistant sessions.

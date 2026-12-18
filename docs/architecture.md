# Architecture

A modular monolith. Each layer only depends on the layers below it.

```
src/cli        commander wiring, formatters (terminal, json, sarif), doctor
src/core       orchestrator (verify/scan), per-area checks, context, findings, errors
src/policy     policy file schema, rule overrides, decision/exit-code engine
src/parser     package spec (npm-package-arg), package.json, package-lock v1/2/3, imports, source scanner
src/registry   registry client (zod-validated), version resolution, tarball download
src/inspector  tar reader, integrity (SRI), install-script heuristics, identity heuristics
src/compatibility  exports-map resolution, TypeScript declaration analysis, JS export analysis, API checker
src/security   OSV client, advisory/CVSS handling, signature + provenance
src/cache      file cache (atomic writes, TTL, stale-for-offline)
src/utils      http (timeout/retry/backoff/Retry-After), concurrency, paths, fs, logger
```

## Flow

`verify`: parse spec → registry packument (abbreviated) → resolve version → version manifest → identity/signature/provenance → download + inspect tarball (integrity, archive issues, manifest confusion, scripts, imports) → OSV → policy → report.

`scan`: package.json + lockfile → graph → direct dependencies in detail (tarballs only when imported by source or install scripts exist; lockfile integrity compared with registry) → undeclared/hallucinated imports → OSV for the whole graph → policy → report.

## Design decisions

- **Own tar reader** (`src/inspector/tar.ts`): streaming, bounded, never touches the filesystem, so path traversal cannot write anything. Planned `tar` dependency was dropped because tar v8's API changed substantially and an extraction library is more surface than needed for read-only inspection.
- **TypeScript 6.x** is a runtime dependency for the Compiler API (static analysis of declaration files in a virtual in-memory program). TypeScript 7 is the native port and does not offer the same JS API.
- **Babel parser** was not needed: the TypeScript parser handles JS/JSX/TS/TSX.
- **Findings, not scores.** Checks emit findings; `policy/` maps them to statuses and decides the exit code.
- **Honest unknowns.** Service errors become `UNKNOWN` findings flagged `incomplete`.

## Extending

New ecosystems/integrations (GitHub Action, MCP) can call `runVerify`/`runScan` from `src/index.ts` and render the returned `Report`; the core has no CLI dependencies.

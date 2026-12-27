# Security model

## What is guaranteed by design

1. Scanned package code is never executed, imported (`import()`/`require()`), or installed. Lifecycle scripts never run. Tarballs are inspected as bytes in memory.
2. Read-only: `package.json`, `package-lock.json` and `node_modules` are never modified (smoke test compares file hashes before/after).
3. No LLM or AI service is used for any decision.
4. All JSON from the network and from files is validated (zod) before use; malformed optional fields are tolerated, malformed required structure is an error.

## Hostile input handling

| Threat                     | Mitigation                                                                                                                                     |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| SSRF via tarball URL       | HTTPS only, host must equal the registry host, no embedded credentials, redirects re-validated (manual, max 4)                                 |
| Path traversal / zip-slip  | nothing is extracted; entry paths are classified (`..`, absolute, drive letters, NUL) and reported as BLOCK                                    |
| Symlinks/hardlinks/devices | recorded and reported, never created                                                                                                           |
| Archive bombs              | limits: 60 MB compressed, 300 MB unpacked, 25,000 entries, 100 MB per entry, 48 MB kept in memory, 2 MB per kept file; checked while streaming |
| Corrupt/truncated archives | distinct findings (BLOCK vs UNKNOWN+incomplete)                                                                                                |
| Tampered metadata          | registry signature verification; integrity compared to bytes; lockfile integrity vs registry; manifest confusion check                         |
| Resource exhaustion        | per-request timeout, bounded concurrency, retry with exponential backoff, `Retry-After` honoured (capped at 30 s)                              |
| Cache poisoning/corruption | records are keyed and shape-checked, corrupted files deleted, atomic writes (temp + rename), directory mode 0700 on POSIX                      |
| Secret leakage             | no env values or tokens are read for requests; reports contain no environment data; no `Authorization` headers are ever sent                   |

## Outbound network connections

| Host                 | When                        | Sent                                                                    |
| -------------------- | --------------------------- | ----------------------------------------------------------------------- |
| `registry.npmjs.org` | verify, scan, doctor        | package names/versions in URL paths, tarball download, `/-/npm/v1/keys` |
| `api.osv.dev`        | verify, scan, doctor        | JSON with `{package:{name,ecosystem:"npm"}, version}` and advisory ids  |
| `api.npmjs.org`      | only for typosquat suspects | package name                                                            |

Optional features add: `pypi.org` (`pypi:` specs), `tuf-repo-cdn.sigstore.dev` (`--verify-provenance`) and your own registries (`--use-npmrc`, which also sends your user-file token to the matching host only). `add` and `fix --write` run your package manager, which makes its own connections and changes your project.

Requests carry `User-Agent: depverify/<version>`. Nothing else is sent: no source code, file paths, project names, or environment. `--offline` opens no sockets.

## Files written by depverify

`verify`, `scan`, `doctor` and `guard` write nothing except the cache directory. `init` writes only with `--write`, only the files listed in [ai-integration.md](ai-integration.md), merges rather than overwrites, and refuses to touch invalid JSON. `guard` fails open (never blocks the assistant because of its own error) and never runs the command it inspects.

## What is NOT claimed

- Not malware detection. Heuristics are labelled as heuristics.
- Provenance is reported, not verified.
- "No advisories" means "none in OSV at that time".
- npm registry signatures prove the registry served that integrity for that name@version, not that the publisher is trustworthy.

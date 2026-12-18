# Testing

| Command                    | What                                                                                                                                          |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `npm test`                 | all unit, integration and e2e tests (fully mocked, **no network**)                                                                            |
| `npm run test:integration` | the verify/scan pipeline against an in-memory mock registry + OSV                                                                             |
| `npm run test:coverage`    | coverage (v8)                                                                                                                                 |
| `npm run test:smoke`       | builds, `npm pack`s, installs the tarball into a clean temp project and exercises the installed CLI against the **real** npm registry and OSV |

Helpers: `tests/helpers/tar-builder.ts` hand-builds tarballs (including malicious entries that real tools refuse to create), `tests/helpers/mock-npm.ts` is a mock registry that signs manifests with a generated ECDSA key, serves tarballs, keys and OSV data.

Malicious fixtures are only ever parsed as bytes; nothing is extracted or executed (a test asserts nothing is written outside the working directory).

CI (`.github/workflows/ci.yml`) runs lint, format, typecheck, coverage, integration and build on Node 22/24/26 × Linux/Windows/macOS, plus the smoke suite on all three systems. Cross-platform execution can only be confirmed by that workflow; local runs cover the OS you are on.

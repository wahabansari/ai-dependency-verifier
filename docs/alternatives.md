# Alternatives and package health

`verify` and `scan` can compare a package with similar ones and tell you how old it is, how maintained it is, which advisories affect it, and which alternative looks healthiest. It is advisory only: it **never changes findings, the result label or the exit code**.

```bash
depverify verify request@2.88.2                  # always compared (up to 5 packages)
depverify scan                                   # auto: only direct deps with advisories or deprecation (up to 8)
depverify scan --alternatives always             # every direct dependency (up to 25)
depverify scan --alternatives never              # skip (also skips the extra network calls)
```

## How candidates are found

1. The package's own `keywords` (generic ones such as `javascript` or `utils` removed) are used for an npm registry search; its description is the fallback.
2. Hits are filtered: the package itself, `@types/*`, plugins or forks named after it (`name-*`, `name.*`) and deprecated packages are dropped.
3. The best five by search relevance are profiled.

Search by keywords finds _similar_ packages, not guaranteed drop-in replacements. This is stated in every report.

## Facts collected per package

Last release date and age, number of releases in 12 months, creation date, weekly downloads (api.npmjs.org), deprecation message, license, bundled TypeScript types, install scripts, `engines.node`, `type` (ESM), and OSV advisories for the exact version (the installed/locked version for your package, the latest version for alternatives). If a fact cannot be obtained it is listed as missing and left **out** of the score instead of guessed.

## Score (0-100, fully visible)

| Part        | Max | Rule                                                                                                                                                       |
| ----------- | --- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Maintenance | 25  | days since last release: <=180 full, <=365 75%, <=730 40%, <=1460 15%, older 0; small cadence adjustment                                                   |
| Security    | 30  | 30 minus 15/critical, 8/high, 3/moderate, 1/low, 2/unrated advisory (for that version)                                                                     |
| Adoption    | 20  | log scale of weekly downloads: 100/week = 0, 10 million/week = full                                                                                        |
| Hygiene     | 10  | license 4, bundled types 3, no install scripts 3                                                                                                           |
| Fit         | 15  | only when a `package.json` exists in `--cwd`: types if you use TypeScript (6), `engines.node` compatible with yours (5), already a dependency of yours (4) |

The total is scaled over the parts that could be evaluated. Caps: a deprecated package scores at most 10, one with an unpatched critical advisory at most 40.

## Verdicts

| Verdict           | Meaning                                                                                                                |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `REPLACE`         | the current package is deprecated or has a critical advisory, and the best alternative is clean and >=10 points better |
| `CONSIDER`        | the best alternative is >=10 points better                                                                             |
| `KEEP`            | no alternative is clearly better (smaller differences are treated as noise)                                            |
| `NO_ALTERNATIVES` | none found through search (not proof that none exist)                                                                  |

If upgrading the same package to its latest version removes advisories, the report says so ("Simplest fix: upgrade") and warns about major version changes.

## Limits

- Popularity is a weak signal; a heavily used package can still be bad (the deprecated `request` package has millions of weekly downloads).
- It does not read source code, check API compatibility with your usage, or estimate migration effort.
- Search relevance comes from the npm registry; unusual or very new packages may not be found.
- Scores are heuristics for ranking, not security guarantees.

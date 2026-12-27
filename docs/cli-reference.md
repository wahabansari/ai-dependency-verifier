# CLI reference

```
depverify [options] <command>

Commands: verify <specs...> | scan | add <specs...> | fix | mcp | doctor | guard | init
scan: --changed-only --base <ref>     add: -D --yes --dry-run --run-scripts
fix:  --write --allow-major           (details: features.md)
Global options (may appear after the command):
  --use-npmrc  --verify-provenance
  --cwd <dir>  --format <terminal|json|sarif>  --output <file>
  --source <path>  --code-file <file>  --offline  --no-cache
  --verbose  --quiet  --timeout <seconds>  --max-concurrency <n>
  --alternatives <auto|always|never>  --fail-on <block|warn|unknown>  --help  --version
```

| Option                    | Applies to   | Notes                                                    |
| ------------------------- | ------------ | -------------------------------------------------------- |
| `--source`, `--code-file` | verify, scan | paths resolve against `--cwd`; a missing path is exit 2  |
| `--output`                | all          | parent directory must exist; the file is overwritten     |
| `--offline`               | all          | never opens a socket; cache only (stale entries allowed) |
| `--fail-on`               | verify, scan | `block` (default), `warn`, `unknown`                     |

### guard

`depverify guard [--command <cmd>]` reads a Claude Code PreToolUse payload from stdin (or checks `--command`). Exit 0 allow, **2 deny** (message on stderr), 1 the guard itself failed (non-blocking). Details: [ai-integration.md](ai-integration.md).

### init

`depverify init [--claude] [--agents] [--cursor] [--copilot] [--ci] [--all] [--write]`. Dry run unless `--write`; at least one target is required. Details: [ai-integration.md](ai-integration.md).

### --alternatives

`auto` (default): `verify` compares every requested package (max 5); `scan` only direct dependencies with advisories or deprecation (max 8). `always`: every direct dependency in `scan` (max 25). `never`: skip. See [alternatives.md](alternatives.md).

Exit codes: 0 ok, 1 findings at/above `--fail-on`, 2 usage/config, 3 service unavailable (incomplete), 4 internal error.

## JSON report (`schemaVersion: "1"`)

```jsonc
{
  "schemaVersion": "1",
  "tool": { "name": "depverify", "version": "0.1.0" },
  "generatedAt": "ISO-8601",
  "command": "verify | scan",
  "target": "string",
  "packages": [{ "name", "version?", "requested?", "direct", "status" }],
  "findings": [{
    "id": "rule#hash", "rule", "check", "status", "severity",
    "package", "version?", "description", "evidence": ["..."], "source",
    "recommendation?", "reference?", "location?": { "file", "line", "column" },
    "timestamp", "incomplete?", "suppressed?"
  }],
  "summary": { "PASS": 0, "WARN": 0, "BLOCK": 0, "UNKNOWN": 0, "SKIPPED": 0 },   // per package
  "findingSummary": { "...": 0 },                                                   // per finding
  "result": "PASSED | WARNINGS | BLOCKED | INCOMPLETE",
  "exitCode": 0,
  "notChecked": ["what this run did not / could not check"],
  "recommendations": [{                                   // advisory only; [] with --alternatives never
    "package": "name", "triggers": ["why it was compared"],
    "current": { "profile": { "version", "lastRelease?", "daysSinceLastRelease?", "releasesLast12Months", "weeklyDownloads?", "deprecated?", "license?", "hasTypes", "vulns": { "critical", "high", "moderate", "low", "unknown", "total" }, "missing": [] }, "score": { "total": 0, "parts": [{ "label", "points", "max", "why" }], "capped?" } },
    "alternatives": [{ "profile": {}, "score": {}, "foundBy", "description?", "notes": [] }],
    "verdict": "KEEP | CONSIDER | REPLACE | NO_ALTERNATIVES | UNKNOWN", "best?": "name",
    "summary": "text", "upgrade?": { "from", "to", "reason" }, "caveats": []
  }],
  "stats": { "requests": 0 },
  "sources": [{ "name", "url", "queriedAt?" }]
}
```

Statuses: `PASS`, `WARN`, `BLOCK`, `UNKNOWN`, `SKIPPED`. Severities: `info`, `low`, `medium`, `high`, `critical`.

## SARIF

SARIF 2.1.0. BLOCK→`error`, WARN→`warning`, UNKNOWN→`note`; PASS/SKIPPED are omitted. Import findings carry real file/line/column; package-level findings point at `package.json:1`.

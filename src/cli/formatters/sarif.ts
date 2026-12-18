import type { Finding, Report } from '../../core/types.js';

const LEVEL: Record<string, 'error' | 'warning' | 'note'> = {
  BLOCK: 'error',
  WARN: 'warning',
  UNKNOWN: 'note',
};

/** SARIF 2.1.0. PASS/SKIPPED findings are omitted: they are not results. */
export function renderSarif(report: Report): string {
  const reportable = report.findings.filter(
    (f) => f.status === 'BLOCK' || f.status === 'WARN' || f.status === 'UNKNOWN',
  );
  const rules = new Map<string, Finding>();
  for (const f of reportable) if (!rules.has(f.rule)) rules.set(f.rule, f);
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'depverify',
            version: report.tool.version,
            informationUri: 'https://www.npmjs.com/package/ai-dependency-verifier',
            rules: [...rules.values()].map((f) => ({
              id: f.rule,
              name: f.check.replace(/[^A-Za-z0-9]+/g, ''),
              shortDescription: { text: f.check },
              fullDescription: { text: f.check },
              helpUri: f.reference ?? 'https://github.com/',
              defaultConfiguration: { level: LEVEL[f.status] ?? 'note' },
            })),
          },
        },
        invocations: [{ executionSuccessful: true, endTimeUtc: report.generatedAt }],
        results: reportable.map((f) => ({
          ruleId: f.rule,
          level: LEVEL[f.status] ?? 'note',
          message: {
            text: `${f.package}${f.version ? `@${f.version}` : ''}: ${f.description}${f.recommendation ? ` Recommendation: ${f.recommendation}` : ''}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.location?.file ?? 'package.json', uriBaseId: '%SRCROOT%' },
                region: { startLine: f.location?.line ?? 1, startColumn: f.location?.column ?? 1 },
              },
            },
          ],
          partialFingerprints: { 'depverifyFinding/v1': f.id },
          properties: {
            status: f.status,
            severity: f.severity,
            package: f.package,
            ...(f.version ? { version: f.version } : {}),
            evidence: f.evidence,
          },
        })),
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}

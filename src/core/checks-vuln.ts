import { makeFinding } from './findings.js';
import type { Finding } from './types.js';
import type { Context } from './context.js';
import { serviceFinding } from './service-errors.js';
import { severityRank, toAdvisory, type VulnSeverity } from '../security/vulnerability-checker.js';

export interface VulnTarget {
  name: string;
  version: string;
  direct: boolean;
  dev?: boolean;
}

export interface VulnScan {
  findings: Finding[];
  queriedAt?: string;
  packagesQueried: number;
}

function statusFor(
  sev: VulnSeverity,
  ctx: Context,
): { status: 'BLOCK' | 'WARN'; severity: 'critical' | 'high' | 'medium' | 'low' } {
  const limit = ctx.policy.vulnBlockSeverity;
  const sevMap = {
    critical: 'critical',
    high: 'high',
    moderate: 'medium',
    low: 'low',
    unknown: 'medium',
  } as const;
  if (sev === 'unknown')
    return { status: ctx.policy.unknownSeverityVuln === 'block' ? 'BLOCK' : 'WARN', severity: 'medium' };
  const blocks =
    limit !== 'none' && severityRank(sev) >= severityRank(limit === 'moderate' ? 'moderate' : limit);
  return { status: blocks ? 'BLOCK' : 'WARN', severity: sevMap[sev] };
}

export async function scanVulnerabilities(
  targets: VulnTarget[],
  ctx: Context,
  scope: string,
): Promise<VulnScan> {
  const unique = new Map<string, VulnTarget>();
  for (const t of targets) if (!unique.has(`${t.name}@${t.version}`)) unique.set(`${t.name}@${t.version}`, t);
  // Private package names are never sent to the public advisory database.
  const hidden = [...unique.values()].filter((t) => ctx.registry.isPrivate(t.name));
  const skipped = hidden.map((t) =>
    makeFinding({
      rule: 'vuln.skipped-private',
      check: 'Known Vulnerabilities',
      status: 'UNKNOWN',
      severity: 'low',
      package: t.name,
      version: t.version,
      description:
        'Package comes from a private registry: its name was not sent to OSV, so advisories were not checked.',
      evidence: [ctx.registry.baseFor(t.name)],
      source: 'configuration',
    }),
  );
  const list = [...unique.values()].filter((t) => !ctx.registry.isPrivate(t.name));
  if (list.length === 0) return { findings: skipped, packagesQueried: 0 };
  ctx.contacted.add('OSV.dev');
  try {
    const batch = await ctx.osv.queryBatch(list.map((t) => ({ name: t.name, version: t.version })));
    const allIds = batch.ids.flat();
    const details = allIds.length ? await ctx.osv.details(allIds) : new Map();
    const findings: Finding[] = [...skipped];
    let withAdvisories = 0;
    list.forEach((t, i) => {
      const ids = batch.ids[i] ?? [];
      if (ids.length) withAdvisories++;
      for (const id of ids) {
        const raw = details.get(id);
        if (!raw) continue;
        const adv = toAdvisory(raw, t.name);
        const ignored =
          ctx.policy.ignoreAdvisories.includes(adv.id) ||
          (adv.cve !== undefined && ctx.policy.ignoreAdvisories.includes(adv.cve));
        const st = statusFor(adv.severity, ctx);
        findings.push(
          makeFinding({
            rule: 'vuln.advisory',
            check: 'Known Vulnerabilities',
            status: ignored ? 'PASS' : st.status,
            severity: ignored ? 'info' : st.severity,
            package: t.name,
            version: t.version,
            description: `${adv.id}${adv.cve ? ` (${adv.cve})` : ''}: ${adv.summary}`,
            evidence: [
              `severity: ${adv.severity}${adv.severitySource ? ` (${adv.severitySource})` : ''}`,
              ...(adv.affectedRange ? [`affected: ${adv.affectedRange}`] : []),
              `fixed in: ${adv.fixedIn ?? 'no fixed version listed'}`,
              `dependency: ${t.direct ? 'direct' : 'transitive'}${t.dev ? ' (dev)' : ''}`,
              ...(adv.modified ? [`advisory modified: ${adv.modified}`] : []),
              `queried: ${batch.queriedAt}`,
              ...(ignored ? ['suppressed by policy ignoreAdvisories'] : []),
            ],
            source: 'OSV.dev',
            recommendation: adv.fixedIn
              ? `Upgrade to ${adv.fixedIn} or later.`
              : 'No fixed version listed; consider an alternative or a mitigation.',
            reference: adv.url,
          }),
        );
        if (ignored) findings[findings.length - 1]!.suppressed = true;
      }
    });
    findings.push(
      makeFinding({
        rule: 'vuln.scan',
        check: 'Known Vulnerabilities',
        status: 'PASS',
        severity: 'info',
        package: scope,
        description: `OSV.dev was queried for ${list.length} package version(s); ${withAdvisories} have known advisories. An empty result does not prove a package is safe.`,
        evidence: [
          `queried at: ${batch.queriedAt}`,
          'database: OSV.dev (npm ecosystem), includes GitHub Security Advisories',
        ],
        source: 'OSV.dev',
        reference: 'https://google.github.io/osv.dev/api/',
      }),
    );
    return { findings, queriedAt: batch.queriedAt, packagesQueried: list.length };
  } catch (err) {
    return {
      findings: [serviceFinding(err, scope, 'Vulnerability scan (OSV.dev)')],
      packagesQueried: 0,
    };
  }
}

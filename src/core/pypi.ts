/**
 * Basic PyPI verification: existence, version, yanked, age and OSV advisories.
 * Nothing is downloaded: there is no file integrity, signature, import or license check for PyPI.
 */
import { z } from 'zod';
import type { Context } from './context.js';
import { makeFinding } from './findings.js';
import { serviceFinding } from './service-errors.js';
import type { Finding, PackageResult } from './types.js';
import { severityRank, toAdvisory } from '../security/vulnerability-checker.js';

export const PYPI_BASE = 'https://pypi.org';

const Release = z.looseObject({
  yanked: z.boolean().optional(),
  upload_time_iso_8601: z.string().optional(),
});
const Project = z.looseObject({
  info: z.looseObject({ version: z.string() }),
  releases: z.record(z.string(), z.array(Release)),
});

export interface PypiResult {
  pkg: PackageResult;
  findings: Finding[];
}

/** "pypi:name" or "pypi:name==1.2.3". */
export function parsePypiSpec(raw: string): { name: string; version?: string } | undefined {
  const m =
    /^pypi:([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:(?:==|@)([A-Za-z0-9][A-Za-z0-9.!+_-]*))?$/.exec(
      raw,
    );
  if (!m) return undefined;
  const name = m[1]!.toLowerCase().replace(/[._-]+/g, '-');
  return m[2] ? { name, version: m[2] } : { name };
}

export async function verifyPypi(raw: string, ctx: Context): Promise<PypiResult> {
  const spec = parsePypiSpec(raw);
  const label = `pypi:${spec?.name ?? raw.slice(5)}`;
  const pkg: PackageResult = { name: label, requested: raw, direct: true, status: 'UNKNOWN' };
  const base = { package: label, source: 'PyPI JSON API' };
  if (!spec)
    return {
      pkg,
      findings: [
        makeFinding({
          ...base,
          rule: 'spec.invalid',
          check: 'Package Source',
          status: 'UNKNOWN',
          severity: 'medium',
          description: 'Use "pypi:name" or "pypi:name==1.2.3"; version ranges are not supported for PyPI.',
          evidence: [`input: ${raw}`],
        }),
      ],
    };

  const findings: Finding[] = [];
  let project;
  ctx.contacted.add('PyPI');
  try {
    const res = await ctx.http.json(`${PYPI_BASE}/pypi/${spec.name}/json`, {
      cacheKey: `pypi:${spec.name}`,
      ttlMs: ctx.policy.cacheTtlSeconds * 1000,
      acceptStatus: [404],
    });
    if (res.status === 404 || res.data === null)
      return {
        pkg,
        findings: [
          makeFinding({
            ...base,
            rule: 'package.not-found',
            check: 'Package Existence',
            status: 'BLOCK',
            severity: 'critical',
            description: `"${spec.name}" does not exist on PyPI.`,
            evidence: [`${PYPI_BASE}/pypi/${spec.name}/json returned 404`],
            recommendation: 'Do not install: an invented name can be registered by an attacker later.',
          }),
        ],
      };
    project = Project.parse(res.data);
  } catch (err) {
    return { pkg, findings: [serviceFinding(err, label, 'PyPI')] };
  }

  const version = spec.version ?? project.info.version;
  const files = project.releases[version];
  if (!files || files.length === 0)
    return {
      pkg,
      findings: [
        makeFinding({
          ...base,
          rule: 'version.missing',
          check: 'Version Existence',
          status: 'BLOCK',
          severity: 'high',
          version,
          description: `Version ${version} of "${spec.name}" has no published files on PyPI.`,
          evidence: [`latest: ${project.info.version}`],
        }),
      ],
    };
  pkg.version = version;
  findings.push(
    makeFinding({
      ...base,
      rule: 'package.exists',
      check: 'Package Existence',
      status: 'PASS',
      severity: 'info',
      version,
      description: `"${spec.name}" ${version} exists on PyPI.`,
      evidence: [`files: ${files.length}`],
    }),
  );
  if (files.every((f) => f.yanked))
    findings.push(
      makeFinding({
        ...base,
        rule: 'version.yanked',
        check: 'Version Status',
        status: 'WARN',
        severity: 'high',
        version,
        description: 'This version has been yanked by its maintainers.',
        evidence: ['all files are marked yanked'],
      }),
    );

  const firstUpload = (list: z.infer<typeof Release>[]) =>
    list
      .map((f) => Date.parse(f.upload_time_iso_8601 ?? ''))
      .filter((n) => !Number.isNaN(n))
      .sort((a, b) => a - b)[0];
  const days = (t: number) => Math.floor((Date.now() - t) / 86_400_000);
  const created = Object.values(project.releases)
    .map(firstUpload)
    .filter((t): t is number => t !== undefined)
    .sort((a, b) => a - b)[0];
  const released = firstUpload(files);
  const young = [
    { rule: 'identity.new-package', at: created, min: ctx.policy.minPackageAgeDays, what: 'Package' },
    { rule: 'version.too-new', at: released, min: ctx.policy.minVersionAgeDays, what: 'This version' },
  ];
  for (const y of young) {
    if (y.at === undefined || days(y.at) >= y.min) continue;
    findings.push(
      makeFinding({
        ...base,
        rule: y.rule,
        check: 'Release Age',
        status: ctx.policy.cooldownAction === 'block' ? 'BLOCK' : 'WARN',
        severity: y.rule === 'identity.new-package' ? 'high' : 'medium',
        version,
        description: `${y.what} is only ${days(y.at)} day(s) old (policy minimum: ${y.min}).`,
        evidence: [`first upload: ${new Date(y.at).toISOString()}`],
      }),
    );
  }

  ctx.contacted.add('OSV.dev');
  try {
    const batch = await ctx.osv.queryBatch([{ name: spec.name, version, ecosystem: 'PyPI' }]);
    const ids = batch.ids[0] ?? [];
    const details = ids.length ? await ctx.osv.details(ids) : new Map();
    for (const id of ids) {
      const record = details.get(id);
      if (!record) continue;
      const adv = toAdvisory(record, spec.name);
      const limit = ctx.policy.vulnBlockSeverity;
      const blocks =
        adv.severity === 'unknown'
          ? ctx.policy.unknownSeverityVuln === 'block'
          : limit !== 'none' && severityRank(adv.severity) >= severityRank(limit);
      const ignored = ctx.policy.ignoreAdvisories.includes(adv.id);
      findings.push({
        ...makeFinding({
          ...base,
          rule: 'vuln.advisory',
          check: 'Known Vulnerabilities',
          status: ignored ? 'PASS' : blocks ? 'BLOCK' : 'WARN',
          severity: ignored ? 'info' : blocks ? 'high' : 'medium',
          version,
          description: `${adv.id}: ${adv.summary}`,
          evidence: [`severity: ${adv.severity}`, `fixed in: ${adv.fixedIn ?? 'not listed'}`],
          source: 'OSV.dev',
          reference: adv.url,
        }),
        ...(ignored ? { suppressed: true } : {}),
      });
    }
    findings.push(
      makeFinding({
        ...base,
        rule: 'vuln.scan',
        check: 'Known Vulnerabilities',
        status: 'PASS',
        severity: 'info',
        version,
        source: 'OSV.dev',
        description: `OSV.dev (PyPI) lists ${ids.length} advisories. An empty result does not prove a package is safe.`,
        evidence: [`queried at: ${batch.queriedAt}`],
      }),
    );
  } catch (err) {
    findings.push(serviceFinding(err, label, 'Vulnerability scan (OSV.dev)'));
  }
  return { pkg, findings };
}

import semver from 'semver';
import type { Context } from './context.js';
import type { Report } from './types.js';
import { toAdvisory } from '../security/vulnerability-checker.js';

export interface FixItem {
  name: string;
  from: string;
  /** Smallest published version found with no known advisory. */
  to?: string;
  advisories: string[];
  direct: boolean;
  major: boolean;
  note: string;
}

async function advisoriesFor(ctx: Context, name: string, version: string) {
  const { ids } = await ctx.osv.queryBatch([{ name, version }]);
  const found = ids[0] ?? [];
  const details = found.length ? await ctx.osv.details(found) : new Map();
  return found.map((id) => {
    const rec = details.get(id);
    return rec ? toAdvisory(rec, name) : { id, fixedIn: undefined };
  });
}

/** Lowest clean version that is at least every advisory's fix, staying as close to `from` as possible. */
async function cleanUpgrade(ctx: Context, name: string, from: string, fixes: string[]) {
  const packument = await ctx.registry.packument(name);
  if (!packument) return undefined;
  const floor = fixes.filter((v) => semver.valid(v)).sort(semver.rcompare)[0];
  const candidates = Object.keys(packument.versions)
    .filter((v) => semver.valid(v) && !semver.prerelease(v) && semver.gt(v, from))
    .filter((v) => !floor || semver.gte(v, floor))
    .filter((v) => !packument.versions[v]?.deprecated)
    .sort(semver.compare);
  const sameMajor = candidates.filter((v) => semver.major(v) === semver.major(from));
  const latest = packument['dist-tags'].latest;
  // Try a few versions only: the first fix, the newest in the same major, then latest.
  const tries = [...new Set([sameMajor[0], sameMajor.at(-1), candidates[0], latest])].filter(
    (v): v is string => Boolean(v) && semver.gt(v as string, from),
  );
  for (const v of tries) if ((await advisoriesFor(ctx, name, v)).length === 0) return v;
  return undefined;
}

/** Turn the advisory findings of a scan into an upgrade plan. Read-only. */
export async function planFixes(ctx: Context, report: Report): Promise<FixItem[]> {
  const direct = new Set(report.packages.filter((p) => p.direct).map((p) => `${p.name}@${p.version}`));
  const vulnerable = new Map<string, { name: string; version: string }>();
  for (const f of report.findings) {
    if (f.rule !== 'vuln.advisory' || f.suppressed || !f.version) continue;
    vulnerable.set(`${f.package}@${f.version}`, { name: f.package, version: f.version });
  }
  const items: FixItem[] = [];
  for (const [key, { name, version }] of vulnerable) {
    const advisories = await advisoriesFor(ctx, name, version);
    const fixes = advisories.map((a) => a.fixedIn).filter((v): v is string => Boolean(v));
    const to = await cleanUpgrade(ctx, name, version, fixes);
    const isDirect = direct.has(key);
    const major = to !== undefined && semver.major(to) !== semver.major(version);
    items.push({
      name,
      from: version,
      ...(to ? { to } : {}),
      advisories: advisories.map((a) => a.id),
      direct: isDirect,
      major,
      note: !to
        ? 'no published version without known advisories was found'
        : !isDirect
          ? 'transitive: update the parent package, or use "overrides" deliberately'
          : major
            ? 'major version change: read the changelog'
            : 'safe to try (same major version)',
    });
  }
  return items.sort((a, b) => Number(b.direct) - Number(a.direct) || a.name.localeCompare(b.name));
}

/** Upgrades `fix --write` is allowed to apply. */
export function applicable(items: FixItem[], allowMajor: boolean): string[] {
  return items.filter((i) => i.direct && i.to && (allowMajor || !i.major)).map((i) => `${i.name}@${i.to}`);
}

export function renderFixPlan(items: FixItem[]): string {
  if (items.length === 0) return 'No known-vulnerable packages found by this scan.\n';
  const lines = ['Upgrade plan (nothing has been changed):', ''];
  for (const i of items) {
    lines.push(
      `  ${i.name}  ${i.from} -> ${i.to ?? '(none)'}  [${i.direct ? 'direct' : 'transitive'}]  ${i.note}`,
      `      advisories: ${i.advisories.join(', ')}`,
    );
  }
  return `${lines.join('\n')}\n`;
}

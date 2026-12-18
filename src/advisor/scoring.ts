import semver from 'semver';
import type { PackageProfile, ProjectHints, Score, ScorePart, VulnCounts } from './types.js';

/** Weights are fixed and printed in every report so the ranking can be audited. */
export const WEIGHTS = { maintenance: 25, security: 30, popularity: 20, hygiene: 10, fit: 15 } as const;

const clamp = (n: number, lo: number, hi: number): number => Math.min(hi, Math.max(lo, n));
const round1 = (n: number): number => Math.round(n * 10) / 10;

export function emptyVulns(): VulnCounts {
  return { critical: 0, high: 0, moderate: 0, low: 0, unknown: 0, total: 0 };
}

function maintenance(p: PackageProfile): ScorePart | undefined {
  const max = WEIGHTS.maintenance;
  if (p.daysSinceLastRelease === undefined) return undefined;
  const d = p.daysSinceLastRelease;
  const base = d <= 180 ? 1 : d <= 365 ? 0.75 : d <= 730 ? 0.4 : d <= 1460 ? 0.15 : 0;
  const cadence = p.releasesLast12Months >= 4 ? 0 : p.releasesLast12Months >= 1 ? -0.05 : -0.1;
  const points = clamp(base + cadence, 0, 1) * max;
  return {
    label: 'Maintenance',
    points: round1(points),
    max,
    why: `last release ${d} day(s) ago, ${p.releasesLast12Months} release(s) in the last 12 months`,
  };
}

function security(p: PackageProfile): ScorePart | undefined {
  const max = WEIGHTS.security;
  if (p.missing.includes('vulnerabilities')) return undefined;
  const v = p.vulns;
  const penalty = v.critical * 15 + v.high * 8 + v.moderate * 3 + v.low + v.unknown * 2;
  return {
    label: 'Security',
    points: round1(clamp(max - penalty, 0, max)),
    max,
    why: v.total
      ? `${v.total} known advisor${v.total === 1 ? 'y' : 'ies'} for ${p.version} (critical ${v.critical}, high ${v.high}, moderate ${v.moderate}, low ${v.low}, unrated ${v.unknown})`
      : `no OSV advisories for ${p.version}`,
  };
}

function popularity(p: PackageProfile): ScorePart | undefined {
  const max = WEIGHTS.popularity;
  if (p.weeklyDownloads === undefined) return undefined;
  const d = Math.max(p.weeklyDownloads, 1);
  // 100 downloads/week => 0 points, 10 million/week => full points (log scale).
  const points = clamp((Math.log10(d) - 2) / 5, 0, 1) * max;
  return {
    label: 'Adoption',
    points: round1(points),
    max,
    why: `${p.weeklyDownloads.toLocaleString('en-US')} downloads last week (popularity is a weak signal, not proof of quality)`,
  };
}

function hygiene(p: PackageProfile): ScorePart {
  const max = WEIGHTS.hygiene;
  let points = 0;
  const why: string[] = [];
  if (p.license) {
    points += 4;
    why.push(`license ${p.license}`);
  } else why.push('no license declared');
  if (p.hasTypes) {
    points += 3;
    why.push('ships TypeScript types');
  } else why.push('no bundled types');
  if (!p.hasInstallScript) {
    points += 3;
    why.push('no install scripts');
  } else why.push('has install scripts');
  return { label: 'Package hygiene', points, max, why: why.join(', ') };
}

function nodeCompatible(range: string | undefined, project: string | undefined): boolean | undefined {
  if (!range || !project) return undefined;
  try {
    const min = semver.minVersion(project);
    return min ? semver.satisfies(min, range) : undefined;
  } catch {
    return undefined;
  }
}

function fit(p: PackageProfile, hints: ProjectHints | undefined): ScorePart | undefined {
  if (!hints) return undefined;
  const max = WEIGHTS.fit;
  let points = 0;
  const why: string[] = [];
  if (hints.usesTypeScript) {
    if (p.hasTypes) {
      points += 6;
      why.push('has types (your project uses TypeScript)');
    } else why.push('no bundled types (your project uses TypeScript)');
  } else points += 6;
  const compat = nodeCompatible(p.nodeEngine, hints.nodeRange);
  if (compat === false) why.push(`requires node ${p.nodeEngine}, your project allows ${hints.nodeRange}`);
  else {
    points += 5;
    if (compat === true) why.push('node engine range compatible with your project');
  }
  if (hints.declared.includes(p.name)) {
    points += 4;
    why.push('already a dependency of your project');
  } else points += 4 * 0.5;
  return { label: 'Fit for your project', points: round1(points), max, why: why.join('; ') || 'neutral' };
}

/** Scores over the parts that could be evaluated, scaled to 0-100 (unknown parts are listed, never guessed). */
export function scoreProfile(p: PackageProfile, hints?: ProjectHints): Score {
  const parts = [maintenance(p), security(p), popularity(p), hygiene(p), fit(p, hints)].filter(
    (x): x is ScorePart => x !== undefined,
  );
  const got = parts.reduce((a, x) => a + x.points, 0);
  const max = parts.reduce((a, x) => a + x.max, 0);
  let total = max === 0 ? 0 : (got / max) * 100;
  let capped: string | undefined;
  if (p.deprecated !== undefined) {
    total = Math.min(total, 10);
    capped = 'deprecated by its maintainers: score capped at 10';
  }
  if (p.vulns.critical > 0) {
    total = Math.min(total, 40);
    capped ??= 'unpatched critical advisory: score capped at 40';
  }
  return { total: Math.round(total), parts, ...(capped ? { capped } : {}) };
}

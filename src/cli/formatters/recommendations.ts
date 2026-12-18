import type { Recommendation, PackageProfile } from '../../advisor/types.js';
import { WEIGHTS } from '../../advisor/scoring.js';

const fmtDate = (iso?: string): string => (iso ? iso.slice(0, 10) : 'unknown');
const fmtDownloads = (n?: number): string => (n === undefined ? 'unknown' : n.toLocaleString('en-US'));

function age(p: PackageProfile): string {
  if (p.daysSinceLastRelease === undefined) return 'last release unknown';
  const y = p.daysSinceLastRelease / 365;
  return `last release ${fmtDate(p.lastRelease)} (${y >= 1 ? `${y.toFixed(1)} years` : `${p.daysSinceLastRelease} days`} ago)`;
}

function vulnLine(p: PackageProfile): string {
  if (p.missing.includes('vulnerabilities')) return 'advisories: unknown (lookup failed)';
  const v = p.vulns;
  return v.total === 0
    ? 'advisories: none in OSV'
    : `advisories: ${v.total} (critical ${v.critical}, high ${v.high}, moderate ${v.moderate}, low ${v.low}, unrated ${v.unknown})`;
}

function profileLines(p: PackageProfile): string[] {
  return [
    `${age(p)}; created ${fmtDate(p.created)}; ${p.releasesLast12Months} release(s) in 12 months`,
    `${vulnLine(p)}; downloads/week: ${fmtDownloads(p.weeklyDownloads)}`,
    `license: ${p.license ?? 'none declared'}; types: ${p.hasTypes ? 'yes' : 'no'}; install scripts: ${p.hasInstallScript ? 'yes' : 'no'}${p.deprecated !== undefined ? '; DEPRECATED' : ''}`,
  ];
}

export function renderRecommendations(
  recs: Recommendation[],
  bold: (s: string) => string,
  dim: (s: string) => string,
): string[] {
  if (recs.length === 0) return [];
  const out: string[] = [
    '',
    bold('ALTERNATIVES AND PACKAGE HEALTH (advisory, does not affect the exit code)'),
    '',
  ];
  for (const r of recs) {
    const cur = r.current.profile;
    out.push(
      bold(`${r.package}@${cur.version}  - score ${r.current.score.total}/100  - verdict: ${r.verdict}`),
    );
    for (const l of profileLines(cur)) out.push(`  ${l}`);
    if (r.current.score.capped) out.push(`  note: ${r.current.score.capped}`);
    if (r.triggers.length) out.push(`  why checked: ${r.triggers.join(' | ')}`);
    if (r.upgrade) out.push(`  UPGRADE: ${r.upgrade.from} -> ${r.upgrade.to}: ${r.upgrade.reason}`);
    out.push(`  ${r.summary}`);
    if (r.alternatives.length) {
      out.push('', '  Alternatives (best first):');
      r.alternatives.forEach((a, i) => {
        const mark = r.best === a.profile.name ? ' <- best' : '';
        out.push(`  ${i + 1}. ${a.profile.name}@${a.profile.version}  score ${a.score.total}/100${mark}`);
        if (a.description) out.push(`     ${a.description.slice(0, 110)}`);
        for (const l of profileLines(a.profile)) out.push(`     ${l}`);
        for (const n of a.notes) out.push(`     fit: ${n}`);
        out.push(dim(`     found by ${a.foundBy}`));
      });
    }
    for (const c of r.caveats) out.push('', dim(`  * ${c}`));
    out.push('');
  }
  out.push(
    dim(
      `Score = Maintenance ${WEIGHTS.maintenance} + Security ${WEIGHTS.security} + Adoption ${WEIGHTS.popularity} + Hygiene ${WEIGHTS.hygiene} + Fit ${WEIGHTS.fit} (scaled to 100 over the parts that could be evaluated). It is a transparent heuristic, not a guarantee.`,
    ),
  );
  return out;
}

import semver from 'semver';
import type { Context } from '../core/context.js';
import { mapLimit } from '../utils/concurrency.js';
import type { SearchResult } from '../registry/metadata.js';
import { buildProfile } from './profile.js';
import { scoreProfile } from './scoring.js';
import type { Candidate, PackageProfile, ProjectHints, Recommendation, Verdict } from './types.js';

const MAX_CANDIDATES = 5;
const STALE_DAYS = 730;
const CONSIDER_MARGIN = 10;
const GENERIC_KEYWORDS = new Set([
  'javascript', 'js', 'node', 'nodejs', 'typescript', 'ts', 'npm', 'library', 'lib', 'util', 'utils',
  'utility', 'module', 'modules', 'tool', 'tools', 'es6', 'esm', 'commonjs', 'browser', 'cli', 'api',
]); // prettier-ignore
const STOP_WORDS = new Set([
  'a',
  'an',
  'the',
  'for',
  'and',
  'or',
  'of',
  'to',
  'in',
  'with',
  'your',
  'is',
  'that',
  'by',
  'on',
]);

export const CAVEAT_NOT_DROP_IN =
  'Alternatives are found through npm search and scored from public metadata. They are NOT guaranteed to be drop-in replacements: compare the API and plan the migration before switching.';

/** Search queries derived from the package's own keywords (preferred) or description. */
export function discoveryQueries(
  name: string,
  keywords: string[] | undefined,
  description: string | undefined,
): string[] {
  const kw = (keywords ?? [])
    .map((k) => k.toLowerCase().trim())
    .filter((k) => k && !GENERIC_KEYWORDS.has(k) && !k.includes(name.toLowerCase()) && /^[a-z0-9-]+$/.test(k))
    .slice(0, 3);
  const queries: string[] = [];
  if (kw.length) queries.push(`keywords:${kw.join(',')}`);
  const words = (description ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, ' ')
    .split(/\s+/)
    .filter((w) => w.length > 2 && !STOP_WORDS.has(w) && w !== name.toLowerCase())
    .slice(0, 6);
  if (words.length >= 2) queries.push(words.join(' '));
  return queries;
}

function eligible(current: string, hit: SearchResult): boolean {
  const n = hit.package.name;
  if (n === current || n.startsWith('@types/')) return false;
  const bare = current.replace(/^@[^/]+\//, '');
  // Plugins/forks named after the package (lodash-foo, lodash.get) are extensions, not competitors.
  if (n.startsWith(`${current}-`) || n.startsWith(`${current}.`) || n.includes(`/${bare}-`)) return false;
  if (/-security$/.test(n)) return false;
  return true;
}

export async function findCandidateNames(
  ctx: Context,
  name: string,
  queries: string[],
): Promise<{ name: string; query: string; description?: string }[]> {
  const seen = new Map<string, { name: string; query: string; description?: string; rank: number }>();
  for (const query of queries) {
    const hits = await ctx.registry.search(query, 20);
    ctx.contacted.add('npm registry');
    hits.forEach((hit, i) => {
      if (!eligible(name, hit) || seen.has(hit.package.name)) return;
      const rank = hit.score?.final ?? 1 - i / 100;
      seen.set(hit.package.name, {
        name: hit.package.name,
        query,
        rank,
        ...(hit.package.description ? { description: hit.package.description } : {}),
      });
    });
    if (seen.size >= MAX_CANDIDATES * 2) break;
  }
  return [...seen.values()].sort((a, b) => b.rank - a.rank).slice(0, MAX_CANDIDATES + 2);
}

function describeProblems(p: PackageProfile): string[] {
  const out: string[] = [];
  if (p.deprecated !== undefined) out.push(`deprecated: ${p.deprecated.slice(0, 120)}`);
  if (p.vulns.critical + p.vulns.high > 0)
    out.push(
      `${p.vulns.critical + p.vulns.high} critical/high advisor${p.vulns.critical + p.vulns.high === 1 ? 'y' : 'ies'} for ${p.version}`,
    );
  else if (p.vulns.total > 0)
    out.push(`${p.vulns.total} advisor${p.vulns.total === 1 ? 'y' : 'ies'} for ${p.version}`);
  if (p.daysSinceLastRelease !== undefined && p.daysSinceLastRelease > STALE_DAYS)
    out.push(`no release for ${(p.daysSinceLastRelease / 365).toFixed(1)} years`);
  return out;
}

export function hasProblem(p: PackageProfile): boolean {
  return describeProblems(p).length > 0;
}

function upgradeAdvice(cur: PackageProfile, latest: PackageProfile | undefined): Recommendation['upgrade'] {
  if (
    !latest ||
    !semver.valid(cur.version) ||
    !semver.valid(latest.version) ||
    !semver.gt(latest.version, cur.version)
  )
    return undefined;
  if (latest.deprecated !== undefined) return undefined;
  const fewer = cur.vulns.total - latest.vulns.total;
  if (fewer <= 0 && cur.deprecated === undefined) return undefined;
  const major = semver.major(latest.version) > semver.major(cur.version);
  const reason =
    fewer > 0
      ? `${latest.version} has ${latest.vulns.total} advisor${latest.vulns.total === 1 ? 'y' : 'ies'} instead of ${cur.vulns.total}`
      : 'the installed version is deprecated but the latest is not';
  return {
    from: cur.version,
    to: latest.version,
    reason: major ? `${reason} (major version change: read the changelog)` : reason,
  };
}

function decide(cur: { profile: PackageProfile; total: number }, best: Candidate | undefined): Verdict {
  if (!best) return 'NO_ALTERNATIVES';
  const margin = best.score.total - cur.total;
  const severe = cur.profile.deprecated !== undefined || cur.profile.vulns.critical > 0;
  const bestClean =
    best.profile.vulns.critical + best.profile.vulns.high === 0 && best.profile.deprecated === undefined;
  if (severe && bestClean && margin >= CONSIDER_MARGIN) return 'REPLACE';
  if (margin >= CONSIDER_MARGIN) return 'CONSIDER';
  return 'KEEP';
}

function summarize(
  v: Verdict,
  name: string,
  cur: number,
  best: Candidate | undefined,
  problems: string[],
): string {
  const prefix = problems.length ? `Problems: ${problems.join('; ')}. ` : '';
  switch (v) {
    case 'REPLACE':
      return `${prefix}Best alternative: ${best!.profile.name} (${best!.score.total}/100 against ${cur}/100 for ${name}). Replacing ${name} is worth planning.`;
    case 'CONSIDER':
      return `${prefix}Best alternative: ${best!.profile.name} (${best!.score.total}/100 against ${cur}/100 for ${name}). Worth evaluating as an alternative.`;
    case 'KEEP':
      return `${prefix}No alternative is clearly better than ${name} (${cur}/100); best found: ${best!.profile.name} at ${best!.score.total}/100. Differences under ${CONSIDER_MARGIN} points are treated as noise.`;
    case 'NO_ALTERNATIVES':
      return `${prefix}No comparable packages were found through npm search. That does not prove none exist.`;
    default:
      return `${prefix}Not enough data to compare.`;
  }
}

/** Compare a package with alternatives found via npm search. Deterministic, no AI involved. */
export async function recommend(
  ctx: Context,
  name: string,
  version: string,
  triggers: string[],
  hints?: ProjectHints,
): Promise<Recommendation | undefined> {
  const built = await buildProfile(ctx, name, version);
  if (!built) return undefined;
  const { profile: currentProfile, manifest } = built;
  const currentScore = scoreProfile(currentProfile, hints);

  const latestBuilt =
    currentProfile.latest && currentProfile.latest !== version
      ? await buildProfile(ctx, name, currentProfile.latest)
      : undefined;

  const queries = discoveryQueries(name, manifest?.keywords, manifest?.description);
  const caveats = [CAVEAT_NOT_DROP_IN];
  if (currentProfile.missing.length)
    caveats.push(`Could not establish for ${name}: ${currentProfile.missing.join(', ')}.`);
  let candidates: Candidate[] = [];
  if (queries.length === 0) {
    caveats.push(`${name} has no usable keywords or description to search for alternatives.`);
  } else {
    const names = await findCandidateNames(ctx, name, queries);
    const built2 = await mapLimit(names, ctx.opts.concurrency, async (c) => {
      const b = await buildProfile(ctx, c.name);
      return b ? { c, b } : undefined;
    });
    candidates = built2
      .filter((x): x is NonNullable<typeof x> => x !== undefined)
      .filter((x) => x.b.profile.deprecated === undefined)
      .map(({ c, b }): Candidate => {
        const score = scoreProfile(b.profile, hints);
        const fitWhy = score.parts.find((p) => p.label === 'Fit for your project')?.why;
        const fitNote = fitWhy && fitWhy !== 'neutral' ? fitWhy : undefined;
        const notes = [
          ...(fitNote ? [fitNote] : []),
          ...(b.profile.moduleType === 'module'
            ? ['declares "type": "module" (ESM): check it works with your require()/import setup']
            : []),
        ];
        return {
          profile: b.profile,
          score,
          foundBy: `npm search: ${c.query}`,
          ...(c.description ? { description: c.description } : {}),
          notes,
        };
      })
      .sort(
        (a, b) =>
          b.score.total - a.score.total ||
          (b.profile.weeklyDownloads ?? 0) - (a.profile.weeklyDownloads ?? 0),
      )
      .slice(0, MAX_CANDIDATES);
    const partial = candidates.filter((x) => x.profile.missing.length);
    if (partial.length)
      caveats.push(
        `Some facts were unavailable for: ${partial.map((x) => x.profile.name).join(', ')} (their scores use only the available parts).`,
      );
  }

  const best = candidates[0];
  const verdict = decide({ profile: currentProfile, total: currentScore.total }, best);
  const problems = describeProblems(currentProfile);
  const upgrade = upgradeAdvice(currentProfile, latestBuilt?.profile);
  return {
    package: name,
    triggers,
    current: { profile: currentProfile, score: currentScore },
    alternatives: candidates,
    verdict,
    ...(best && (verdict === 'REPLACE' || verdict === 'CONSIDER') ? { best: best.profile.name } : {}),
    summary:
      summarize(verdict, name, currentScore.total, best, problems) +
      (upgrade && verdict !== 'REPLACE'
        ? ` Simplest fix: upgrade ${name} to ${upgrade.to} instead of switching packages.`
        : ''),
    ...(upgrade ? { upgrade } : {}),
    caveats,
  };
}

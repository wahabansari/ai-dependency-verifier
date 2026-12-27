import type { Context } from './context.js';
import { errorMessage } from './errors.js';
import { serviceFinding } from './service-errors.js';
import type { Finding, PackageResult } from './types.js';
import { recommend } from '../advisor/alternatives.js';
import { loadProjectHints } from '../advisor/project-hints.js';
import type { Recommendation } from '../advisor/types.js';

export type AlternativesMode = 'auto' | 'always' | 'never';

const CAP = { verify: 5, scanAuto: 8, scanAlways: 25 } as const;
const TRIGGER_RULES = new Set(['vuln.advisory', 'version.deprecated']);

function triggersFor(name: string, findings: Finding[]): string[] {
  return findings
    .filter(
      (f) => f.package === name && TRIGGER_RULES.has(f.rule) && (f.status === 'WARN' || f.status === 'BLOCK'),
    )
    .map((f) => f.description.split('\n')[0]!.slice(0, 140));
}

/**
 * Optional advice layer: compares packages with alternatives. Never changes findings or the exit code;
 * failures are reported as notes so a flaky search can not turn a clean scan into a failed one.
 */
export async function collectRecommendations(
  ctx: Context,
  command: 'verify' | 'scan',
  packages: PackageResult[],
  findings: Finding[],
): Promise<{ recommendations: Recommendation[]; notes: string[] }> {
  const mode = ctx.opts.alternatives;
  if (mode === 'never') return { recommendations: [], notes: [] };

  const eligible = packages.filter(
    (p) =>
      p.direct &&
      p.version &&
      p.status !== 'SKIPPED' &&
      !p.name.startsWith('pypi:') &&
      !ctx.registry.isPrivate(p.name),
  );
  let chosen: { pkg: PackageResult; triggers: string[] }[];
  let skipped = 0;
  if (command === 'verify' || mode === 'always') {
    const cap = command === 'verify' ? CAP.verify : CAP.scanAlways;
    chosen = eligible.map((pkg) => ({ pkg, triggers: triggersFor(pkg.name, findings) }));
    skipped = Math.max(0, chosen.length - cap);
    chosen = chosen.slice(0, cap);
  } else {
    const flagged = eligible
      .map((pkg) => ({ pkg, triggers: triggersFor(pkg.name, findings) }))
      .filter((x) => x.triggers.length > 0);
    skipped = Math.max(0, flagged.length - CAP.scanAuto);
    chosen = flagged.slice(0, CAP.scanAuto);
  }

  const notes: string[] = [];
  if (skipped)
    notes.push(
      `Alternatives: ${skipped} more package(s) were not compared (limit reached). Use "depverify verify <name>" for each.`,
    );
  if (command === 'scan' && mode === 'auto')
    notes.push(
      'Alternatives were looked up only for direct dependencies with advisories or deprecation. Use --alternatives always to compare every direct dependency.',
    );
  if (chosen.length === 0) return { recommendations: [], notes };

  ctx.log.info(`Looking for alternatives to ${chosen.length} package(s) via npm search...`);
  const hints = await loadProjectHints(ctx.opts.cwd);
  const recommendations: Recommendation[] = [];
  for (const { pkg, triggers } of chosen) {
    try {
      const rec = await recommend(ctx, pkg.name, pkg.version!, triggers, hints);
      if (rec) recommendations.push(rec);
    } catch (err) {
      // Service failures are reported, never hidden; unexpected errors still surface.
      serviceFinding(err, pkg.name, 'Alternatives lookup'); // rethrows anything that is not a service failure
      notes.push(`Alternatives for ${pkg.name} could not be determined: ${errorMessage(err)}`);
    }
  }
  return { recommendations, notes };
}

import { makeFinding } from './findings.js';
import { serviceFinding } from './service-errors.js';
import type { Finding } from './types.js';
import type { Context } from './context.js';
import { licenseOf, type VersionManifest } from '../registry/metadata.js';

const DAY_MS = 86_400_000;
const daysSince = (iso: string): number => Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / DAY_MS));

/**
 * Cooldown check: very new packages and versions are where most supply-chain attacks and
 * "slopsquatted" names are caught by others, so waiting a few days is cheap protection.
 */
export async function ageFindings(name: string, version: string, ctx: Context): Promise<Finding[]> {
  const { minPackageAgeDays, minVersionAgeDays } = ctx.policy;
  if (minPackageAgeDays === 0 && minVersionAgeDays === 0) return [];
  let activity;
  try {
    activity = await ctx.registry.activity(name);
  } catch (err) {
    return [serviceFinding(err, name, 'Package age check', version)];
  }
  if (!activity) return [];
  const out: Finding[] = [];
  const base = { package: name, version, status: 'WARN' as const, source: 'npm registry publish dates' };

  if (minPackageAgeDays > 0 && activity.created) {
    const age = daysSince(activity.created);
    if (age < minPackageAgeDays) {
      const downloads = await ctx.registry.weeklyDownloads(name);
      out.push(
        makeFinding({
          ...base,
          rule: 'identity.new-package',
          check: 'Package Age',
          severity: 'high',
          description: `This package was first published ${age} day(s) ago (policy minimum: ${minPackageAgeDays}). New names suggested by AI assistants are a known attack route (slopsquatting).`,
          evidence: [`created: ${activity.created}`, `weekly downloads: ${downloads ?? 'unknown'}`],
          recommendation:
            'Confirm the publisher and repository before installing, or choose an established package.',
        }),
      );
    }
  }
  const published = activity.recent[version];
  if (minVersionAgeDays > 0 && published) {
    const age = daysSince(published);
    if (age < minVersionAgeDays) {
      out.push(
        makeFinding({
          ...base,
          rule: 'version.too-new',
          check: 'Release Cooldown',
          severity: 'medium',
          description: `Version ${version} was published ${age} day(s) ago (policy cooldown: ${minVersionAgeDays}).`,
          evidence: [`published: ${published}`],
          recommendation: 'Wait for the cooldown to pass or pin the previous version.',
        }),
      );
    }
  }
  return out;
}

/** Evaluate a (simple) SPDX expression: any OR branch may pass; every AND part must pass. */
export function licenseAllowed(expr: string, allowed: string[], blocked: string[]): boolean {
  const ok = (id: string): boolean => {
    const k = id.replace(/\+$/, '').toLowerCase();
    if (blocked.some((b) => b.toLowerCase() === k)) return false;
    return allowed.length === 0 || allowed.some((a) => a.toLowerCase() === k);
  };
  const tokens = expr.match(/\(|\)|[^\s()]+/g) ?? [];
  let i = 0;
  const atom = (): boolean => {
    const t = tokens[i++];
    if (t === '(') {
      const v = or();
      i++; // ")"
      return v;
    }
    if (tokens[i]?.toUpperCase() === 'WITH') i += 2; // exceptions only widen permissions
    return t !== undefined && ok(t);
  };
  const and = (): boolean => {
    let v = atom();
    while (tokens[i]?.toUpperCase() === 'AND') {
      i++;
      v = atom() && v;
    }
    return v;
  };
  const or = (): boolean => {
    let v = and();
    while (tokens[i]?.toUpperCase() === 'OR') {
      i++;
      v = and() || v;
    }
    return v;
  };
  return or();
}

export function licenseFindings(manifest: VersionManifest, ctx: Context): Finding[] {
  const { allowedLicenses, blockedLicenses } = ctx.policy;
  if (allowedLicenses.length === 0 && blockedLicenses.length === 0) return [];
  const license = licenseOf(manifest.license);
  if (license && licenseAllowed(license, allowedLicenses, blockedLicenses)) return [];
  return [
    makeFinding({
      rule: 'license.denied',
      check: 'License Policy',
      package: manifest.name,
      version: manifest.version,
      source: 'registry manifest + .depverifyrc.json',
      status: 'WARN',
      severity: 'medium',
      description: license
        ? `License "${license}" is not permitted by your license policy.`
        : 'No license is declared, so your license policy cannot be satisfied.',
      evidence: [
        `declared: ${license ?? '(none)'}`,
        ...(allowedLicenses.length ? [`allowed: ${allowedLicenses.join(', ')}`] : []),
        ...(blockedLicenses.length ? [`blocked: ${blockedLicenses.join(', ')}`] : []),
      ],
      recommendation: 'Choose a package with a permitted license, or adjust the policy deliberately.',
    }),
  ];
}

import { HttpError, InvalidResponseError, NetworkError, OfflineMissError } from '../core/errors.js';
import type { Context } from '../core/context.js';
import { licenseOf, type VersionManifest } from '../registry/metadata.js';
import { toAdvisory } from '../security/vulnerability-checker.js';
import { emptyVulns } from './scoring.js';
import type { PackageProfile, VulnCounts } from './types.js';

const DAY = 86_400_000;
const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall'];

function isServiceError(err: unknown): boolean {
  return (
    err instanceof HttpError ||
    err instanceof NetworkError ||
    err instanceof InvalidResponseError ||
    err instanceof OfflineMissError
  );
}

/** Run an optional lookup; service failures become an entry in `missing`, programmer errors still throw. */
async function soft<T>(missing: string[], label: string, fn: () => Promise<T>): Promise<T | undefined> {
  try {
    return await fn();
  } catch (err) {
    if (!isServiceError(err)) throw err;
    missing.push(label);
    return undefined;
  }
}

export async function vulnCounts(ctx: Context, name: string, version: string): Promise<VulnCounts> {
  const { ids } = await ctx.osv.queryBatch([{ name, version }]);
  const found = ids[0] ?? [];
  const counts = emptyVulns();
  if (found.length === 0) return counts;
  const details = await ctx.osv.details(found);
  for (const id of found) {
    const rec = details.get(id);
    const sev = rec ? toAdvisory(rec, name).severity : 'unknown';
    counts[sev] += 1;
    counts.total += 1;
  }
  return counts;
}

function hasTypes(m: VersionManifest): boolean {
  if (m.types || m.typings) return true;
  try {
    return JSON.stringify(m.exports ?? '').includes('"types"');
  } catch {
    return false;
  }
}

function applyManifest(profile: PackageProfile, m: VersionManifest): void {
  const license = licenseOf(m.license);
  if (m.deprecated) profile.deprecated = typeof m.deprecated === 'string' ? m.deprecated : 'deprecated';
  if (license) profile.license = license;
  const node = m.engines?.node;
  if (node) profile.nodeEngine = node;
  if (m.type) profile.moduleType = m.type;
  profile.hasTypes = hasTypes(m);
  profile.hasInstallScript = Boolean(m.hasInstallScript) || INSTALL_HOOKS.some((h) => m.scripts?.[h]);
}

/**
 * Gather the facts used for comparison. `version` defaults to the latest dist-tag.
 * Returns undefined if the package does not exist in the registry.
 */
export async function buildProfile(
  ctx: Context,
  name: string,
  version?: string,
): Promise<{ profile: PackageProfile; manifest?: VersionManifest } | undefined> {
  const missing: string[] = [];
  const activity = await soft(missing, 'release history', () => ctx.registry.activity(name));
  if (activity === null) return undefined;
  const target = version ?? activity?.latest;
  if (!target) return undefined;

  const profile: PackageProfile = {
    name,
    version: target,
    releasesLast12Months: activity?.releasesLast12Months ?? 0,
    hasTypes: false,
    hasInstallScript: false,
    vulns: emptyVulns(),
    missing,
  };
  if (activity) {
    if (activity.latest) profile.latest = activity.latest;
    if (activity.created) profile.created = activity.created;
    if (activity.latestPublished) {
      profile.lastRelease = activity.latestPublished;
      profile.daysSinceLastRelease = Math.max(
        0,
        Math.floor((Date.now() - Date.parse(activity.latestPublished)) / DAY),
      );
    }
  }

  const [manifest, downloads, vulns] = await Promise.all([
    soft(missing, 'package manifest', () => ctx.registry.manifest(name, target)),
    soft(missing, 'download count', () => ctx.registry.weeklyDownloads(name)),
    soft(missing, 'vulnerabilities', () => vulnCounts(ctx, name, target)),
  ]);
  if (manifest) applyManifest(profile, manifest);
  if (downloads !== undefined) profile.weeklyDownloads = downloads;
  else if (!missing.includes('download count')) missing.push('download count');
  if (vulns) profile.vulns = vulns;
  ctx.contacted.add('OSV.dev');
  ctx.contacted.add('npm registry');
  return { profile, ...(manifest ? { manifest } : {}) };
}

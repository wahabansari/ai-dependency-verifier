import { ArchiveError, errorMessage } from './errors.js';
import { makeFinding } from './findings.js';
import type { Finding } from './types.js';
import type { Context } from './context.js';
import { serviceFinding } from './service-errors.js';
import { checkImport } from '../compatibility/api-checker.js';
import type { PackageSnapshot } from '../compatibility/import-resolver.js';
import { parseSri, sriFromShasum } from '../inspector/integrity.js';
import type { ImportRef } from '../parser/imports.js';
import { splitSpecifier } from '../parser/imports.js';
import type { VersionManifest } from '../registry/metadata.js';
import { downloadAndInspect } from '../registry/tarball.js';

export interface TarballOutcome {
  findings: Finding[];
  snapshot?: PackageSnapshot;
  /** Scripts from the tarball's own package.json (what npm would actually run). */
  tarballScripts?: Record<string, string>;
}

const safeParse = (text: string | undefined): Record<string, unknown> | undefined => {
  if (!text) return undefined;
  try {
    const v = JSON.parse(text) as unknown;
    return typeof v === 'object' && v !== null && !Array.isArray(v)
      ? (v as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
};

export async function inspectTarball(manifest: VersionManifest, ctx: Context): Promise<TarballOutcome> {
  const { name, version } = manifest;
  const dist = manifest.dist;
  const base = { package: name, version, source: 'npm registry tarball' };
  if (!dist?.tarball) {
    return {
      findings: [
        makeFinding({
          ...base,
          rule: 'tarball.unavailable',
          check: 'Tarball Inspection',
          status: 'UNKNOWN',
          severity: 'medium',
          description: 'The registry metadata has no tarball URL.',
          evidence: [],
        }),
      ],
    };
  }
  const findings: Finding[] = [];
  const expected = parseSri(dist.integrity) ?? sriFromShasum(dist.shasum);
  if (!expected) {
    findings.push(
      makeFinding({
        ...base,
        rule: 'integrity.missing',
        check: 'Tarball Integrity',
        status: 'UNKNOWN',
        severity: 'medium',
        description: dist.integrity
          ? 'The registry integrity value is malformed, so the download cannot be verified.'
          : 'The registry provides no integrity value for this tarball.',
        evidence: [`integrity: ${dist.integrity ?? '(absent)'}`, `shasum: ${dist.shasum ?? '(absent)'}`],
      }),
    );
  }
  ctx.contacted.add('npm registry (tarball)');
  let inspection;
  try {
    inspection = await downloadAndInspect(
      ctx.http,
      dist.tarball,
      expected,
      ctx.registry.hostFor(name),
      ctx.limits,
    );
  } catch (err) {
    if (err instanceof ArchiveError) {
      const retryable = err.reason === 'truncated';
      findings.push(
        makeFinding({
          ...base,
          rule: retryable
            ? 'tarball.truncated'
            : err.reason === 'corrupt'
              ? 'tarball.invalid'
              : 'tarball.unsafe',
          check: 'Tarball Inspection',
          status: retryable ? 'UNKNOWN' : 'BLOCK',
          severity: retryable ? 'medium' : 'high',
          description: err.message,
          evidence: [`reason: ${err.reason}`, `url: ${dist.tarball}`],
          recommendation: retryable
            ? 'Retry; the transfer was interrupted or the archive is cut short.'
            : 'Do not install this version until the archive problem is understood.',
          ...(retryable ? { incomplete: true } : {}),
        }),
      );
      return { findings };
    }
    findings.push(serviceFinding(err, name, 'Tarball download', version));
    return { findings };
  }

  const integ = inspection.integrity;
  if (integ.ok === true) {
    findings.push(
      makeFinding({
        ...base,
        rule: 'integrity.verified',
        check: 'Tarball Integrity',
        status: 'PASS',
        severity: 'info',
        description: `Downloaded tarball matches the registry ${integ.algo} digest.`,
        evidence: [
          `algorithm: ${integ.algo}`,
          `compressed bytes: ${inspection.compressedBytes}`,
          ...(integ.algo === 'sha1' ? ['note: sha1 is a legacy algorithm'] : []),
        ],
      }),
    );
  } else if (integ.ok === false) {
    findings.push(
      makeFinding({
        ...base,
        rule: 'integrity.mismatch',
        check: 'Tarball Integrity',
        status: 'BLOCK',
        severity: 'critical',
        description: 'The downloaded tarball does NOT match the integrity digest advertised by the registry.',
        evidence: [`algorithm: ${integ.algo}`, `expected: ${dist.integrity ?? dist.shasum}`],
        recommendation:
          'Do not install. The package was altered in transit or the registry metadata is inconsistent.',
      }),
    );
    return { findings };
  }

  for (const issue of inspection.issues) {
    if (issue.kind === 'nested-archive') continue;
    const unsafePath =
      issue.kind === 'path-traversal' || issue.kind === 'absolute-path' || issue.kind === 'invalid-path';
    findings.push(
      makeFinding({
        ...base,
        rule: unsafePath ? 'tarball.unsafe' : 'tarball.link',
        check: 'Tarball Inspection',
        status: unsafePath ? 'BLOCK' : 'WARN',
        severity: unsafePath ? 'critical' : 'medium',
        description: unsafePath
          ? `Archive contains an unsafe path (${issue.kind}).`
          : `Archive contains a ${issue.kind.replace('-', ' ')}; it was recorded, never created on disk.`,
        evidence: [`path: ${issue.path}`, ...(issue.detail ? [issue.detail] : [])],
        recommendation: 'Do not install unless you understand why the package ships this entry.',
      }),
    );
  }

  const tarPkg = safeParse(inspection.files.get('package.json'));
  if (!tarPkg) {
    findings.push(
      makeFinding({
        ...base,
        rule: 'manifest.invalid',
        check: 'Package Manifest',
        status: 'WARN',
        severity: 'medium',
        description: 'The tarball has no readable package.json at its root.',
        evidence: [],
      }),
    );
  } else {
    const mismatches: string[] = [];
    if (tarPkg.name !== name) mismatches.push(`name: registry "${name}" vs tarball "${String(tarPkg.name)}"`);
    if (tarPkg.version !== version)
      mismatches.push(`version: registry "${version}" vs tarball "${String(tarPkg.version)}"`);
    const regScripts = JSON.stringify(pickInstall(manifest.scripts));
    const tarScripts = JSON.stringify(pickInstall(tarPkg.scripts as Record<string, string> | undefined));
    if (regScripts !== tarScripts)
      mismatches.push(`install-time scripts differ: registry ${regScripts} vs tarball ${tarScripts}`);
    if (mismatches.length) {
      findings.push(
        makeFinding({
          ...base,
          rule: 'manifest.confusion',
          check: 'Manifest Consistency',
          status: 'WARN',
          severity: 'high',
          description:
            'Registry metadata differs from the package.json inside the tarball ("manifest confusion"). npm uses the tarball contents when installing.',
          evidence: mismatches,
          recommendation: 'Review the tarball package.json, not just the registry page.',
        }),
      );
    }
  }

  const snapshot: PackageSnapshot = {
    name,
    version,
    pkg: tarPkg ?? { ...manifest },
    files: inspection.files,
    fileList: new Set(inspection.fileList),
  };
  const scripts = tarPkg ? (tarPkg.scripts as Record<string, string> | undefined) : manifest.scripts;
  return { findings, snapshot, ...(scripts ? { tarballScripts: scripts } : {}) };
}

function pickInstall(scripts: Record<string, string> | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of ['preinstall', 'install', 'postinstall']) {
    const v = scripts?.[k];
    if (typeof v === 'string') out[k] = v;
  }
  return out;
}

export function compatibilityFindings(refs: ImportRef[], snap: PackageSnapshot): Finding[] {
  const out: Finding[] = [];
  for (const ref of refs) {
    const split = ref.specifier ? splitSpecifier(ref.specifier) : undefined;
    if (!split || split.name !== snap.name) continue;
    let checks;
    try {
      checks = checkImport(ref, snap);
    } catch (err) {
      out.push(
        makeFinding({
          rule: 'import.unknown',
          check: 'API Compatibility',
          status: 'UNKNOWN',
          severity: 'low',
          package: snap.name,
          version: snap.version,
          description: `Static analysis failed for import "${ref.specifier}": ${errorMessage(err)}`,
          evidence: [],
          source: 'static analysis',
          location: { file: ref.file, line: ref.line, column: ref.column },
        }),
      );
      continue;
    }
    for (const c of checks) {
      const status = c.status === 'COMPATIBLE' ? 'PASS' : c.status === 'INCOMPATIBLE' ? 'BLOCK' : 'UNKNOWN';
      out.push(
        makeFinding({
          rule:
            c.status === 'COMPATIBLE'
              ? 'import.compatible'
              : c.status === 'INCOMPATIBLE'
                ? 'import.incompatible'
                : 'import.unknown',
          check: 'API Compatibility',
          status,
          severity: c.status === 'INCOMPATIBLE' ? 'high' : c.status === 'UNKNOWN' ? 'low' : 'info',
          package: snap.name,
          version: snap.version,
          description: `[${c.status}] ${c.message}`,
          evidence: c.evidence,
          source: 'static analysis of package tarball (no code executed)',
          recommendation:
            c.status === 'INCOMPATIBLE'
              ? 'Fix the import or choose a version/subpath that provides it.'
              : undefined,
          location: { file: ref.file, line: ref.line, column: ref.column },
        }),
      );
    }
  }
  return out;
}

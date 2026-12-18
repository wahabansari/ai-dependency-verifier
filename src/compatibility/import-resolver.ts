import semver from 'semver';
import path from 'node:path/posix';
import { resolveExports } from './exports-map.js';
import { probeFile } from './js-exports.js';

export interface PackageSnapshot {
  name: string;
  version: string;
  pkg: Record<string, unknown>;
  /** Text files kept from the tarball (package-relative path). */
  files: Map<string, string>;
  /** All file paths in the tarball. */
  fileList: Set<string>;
}

export type ResolveMode = 'import' | 'require';

export type TargetResolution =
  | {
      status: 'ok';
      runtimeFile?: string;
      typesFile?: string;
      viaExports: boolean;
      notes: string[];
      /** require() of a package that only exposes an ESM entry. */
      requireOfEsmOnly?: boolean;
      typesVersionsUsed?: boolean;
    }
  | { status: 'missing-subpath'; message: string; evidence: string[] }
  | { status: 'unknown'; message: string };

const TYPE_EXT = /\.d\.(m|c)?ts$/;
const clean = (p: string): string => path.normalize(p.replace(/^\.\//, ''));

function siblingDeclaration(runtime: string, fileList: Set<string>): string | undefined {
  const candidates = [
    runtime.replace(/\.js$/, '.d.ts'),
    runtime.replace(/\.mjs$/, '.d.mts'),
    runtime.replace(/\.cjs$/, '.d.cts'),
    runtime.replace(/\.(m|c)?js$/, '.d.ts'),
  ];
  return candidates.find((c) => c !== runtime && fileList.has(c));
}

function applyTypesVersions(tv: unknown, rel: string, fileList: Set<string>): string | undefined {
  if (typeof tv !== 'object' || tv === null) return undefined;
  for (const [range, mapping] of Object.entries(tv as Record<string, unknown>)) {
    if (range !== '*' && !semver.validRange(range)) continue;
    if (range !== '*' && !semver.satisfies('5.9.0', range, { includePrerelease: true })) continue;
    if (typeof mapping !== 'object' || mapping === null) continue;
    for (const [pat, targets] of Object.entries(mapping as Record<string, unknown>)) {
      const star = pat.indexOf('*');
      let captured: string | undefined;
      if (star === -1) captured = pat === rel ? '' : undefined;
      else if (rel.startsWith(pat.slice(0, star)) && rel.endsWith(pat.slice(star + 1))) {
        captured = rel.slice(star, rel.length - (pat.length - star - 1));
      }
      if (captured === undefined || !Array.isArray(targets)) continue;
      for (const t of targets) {
        if (typeof t !== 'string') continue;
        const cand = clean(t.replace('*', captured));
        const found = [cand, `${cand}.d.ts`, `${cand}/index.d.ts`].find((c) => fileList.has(c));
        if (found) return found;
      }
    }
  }
  return undefined;
}

function resolveWithoutExports(snap: PackageSnapshot, subpath: string): TargetResolution {
  const { pkg, fileList, files } = snap;
  const notes: string[] = [];
  let runtimeFile: string | undefined;
  let typesFile: string | undefined;
  const hasTv = pkg.typesVersions !== undefined;
  if (subpath === '.') {
    const main = typeof pkg.main === 'string' ? pkg.main : 'index.js';
    runtimeFile =
      probeFile(fileList, main) ??
      (typeof pkg.module === 'string' ? probeFile(fileList, pkg.module) : undefined);
    const declared = [pkg.types, pkg.typings].find((x): x is string => typeof x === 'string');
    typesFile = declared
      ? (probeFile(fileList, declared.replace(/\.d\.(m|c)?ts$/, '') + '.d.ts') ?? clean(declared))
      : undefined;
    if (typesFile && !fileList.has(typesFile)) typesFile = undefined;
    typesFile ??= runtimeFile ? siblingDeclaration(runtimeFile, fileList) : undefined;
    typesFile ??= fileList.has('index.d.ts') ? 'index.d.ts' : undefined;
    if (hasTv) {
      const mapped = applyTypesVersions(pkg.typesVersions, typesFile ?? 'index.d.ts', fileList);
      if (mapped) typesFile = mapped;
    }
  } else {
    const rel = subpath.slice(2);
    runtimeFile = probeFile(fileList, rel) ?? (fileList.has(`${rel}.json`) ? `${rel}.json` : undefined);
    typesFile = [`${rel}.d.ts`, `${rel}/index.d.ts`, rel.replace(/\.js$/, '.d.ts')].find((c) =>
      fileList.has(c),
    );
    if (hasTv) {
      const mapped = applyTypesVersions(pkg.typesVersions, rel, fileList);
      if (mapped) typesFile = mapped;
    }
    if (!runtimeFile && !typesFile) {
      return {
        status: 'missing-subpath',
        message: `Package "${snap.name}@${snap.version}" has no file for subpath "${subpath}".`,
        evidence: [
          `no "exports" field; searched ${rel}, ${rel}.js, ${rel}/index.js, ${rel}.d.ts in the published tarball`,
        ],
      };
    }
  }
  if (!runtimeFile && !typesFile) {
    return {
      status: 'unknown',
      message: `Could not locate an entry file for "${snap.name}" in the tarball (main/types missing).`,
    };
  }
  if (!files.size) notes.push('no analysable files kept from tarball');
  return {
    status: 'ok',
    ...(runtimeFile ? { runtimeFile } : {}),
    ...(typesFile ? { typesFile } : {}),
    viaExports: false,
    notes,
    ...(hasTv ? { typesVersionsUsed: true } : {}),
  };
}

export function resolveTargets(snap: PackageSnapshot, subpath: string, mode: ResolveMode): TargetResolution {
  const exp = snap.pkg.exports;
  if (exp === undefined || exp === null) return resolveWithoutExports(snap, subpath);

  const runtimeConds =
    mode === 'import' ? ['node', 'import', 'module-sync'] : ['node', 'require', 'module-sync'];
  const run = resolveExports(exp, subpath, runtimeConds);
  const notes: string[] = [];
  let requireOfEsmOnly = false;
  let runtimeTarget: string | undefined;

  if (run.found) runtimeTarget = run.targets[0];
  else if (mode === 'require') {
    const alt = resolveExports(exp, subpath, ['node', 'import']);
    if (alt.found) {
      runtimeTarget = alt.targets[0];
      requireOfEsmOnly = true;
    }
  }
  if (!runtimeTarget) {
    const reason = run.found ? 'no-condition' : run.reason;
    const keys =
      typeof exp === 'object' && exp
        ? Object.keys(exp as object)
            .slice(0, 12)
            .join(', ')
        : String(exp);
    return {
      status: 'missing-subpath',
      message:
        reason === 'no-subpath'
          ? `Subpath "${subpath}" is not exported by "${snap.name}@${snap.version}" (package.json "exports").`
          : `Subpath "${subpath}" of "${snap.name}@${snap.version}" has no target for ${mode} (reason: ${reason}).`,
      evidence: [`package.json exports keys: ${keys}`],
    };
  }

  const typesRes = resolveExports(exp, subpath, ['types', ...runtimeConds]);
  let typesFile: string | undefined;
  const typesTarget = typesRes.found ? typesRes.targets[0] : undefined;
  if (typesTarget && TYPE_EXT.test(typesTarget) && snap.fileList.has(clean(typesTarget)))
    typesFile = clean(typesTarget);
  const runtimeFile = snap.fileList.has(clean(runtimeTarget)) ? clean(runtimeTarget) : undefined;
  if (!typesFile && runtimeFile) typesFile = siblingDeclaration(runtimeFile, snap.fileList);
  if (!typesFile && subpath === '.') {
    const declared = [snap.pkg.types, snap.pkg.typings].find((x): x is string => typeof x === 'string');
    if (declared && snap.fileList.has(clean(declared))) {
      typesFile = clean(declared);
      notes.push('types taken from top-level "types" field');
    }
  }
  if (!runtimeFile && !typesFile) {
    return {
      status: 'unknown',
      message: `Export target "${runtimeTarget}" is not present in the published tarball (may be generated at install time).`,
    };
  }
  return {
    status: 'ok',
    ...(runtimeFile ? { runtimeFile } : {}),
    ...(typesFile ? { typesFile } : {}),
    viaExports: true,
    notes,
    ...(requireOfEsmOnly ? { requireOfEsmOnly } : {}),
  };
}

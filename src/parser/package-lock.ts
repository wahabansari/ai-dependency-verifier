import fs from 'node:fs/promises';
import path from 'node:path';
import { DepverifyError } from '../core/errors.js';

export type LockKind = 'registry' | 'git' | 'file' | 'link' | 'remote' | 'unknown';

export interface LockEntry {
  /** Real registry package name (aliases resolved). */
  name: string;
  version: string;
  /** Install path key (v2/v3) or dependency path (v1). */
  path: string;
  resolved?: string;
  integrity?: string;
  dev: boolean;
  optional: boolean;
  peer: boolean;
  /** Name under which it is declared (differs from `name` for npm aliases). */
  aliasOf?: string;
  kind: LockKind;
}

export interface ParsedLock {
  lockfileVersion: number;
  entries: LockEntry[];
  /** File the entries were read from. */
  source?: string;
  /** Root `dependencies`-style declarations found in the lockfile root (v2/v3). */
  rootDeclared: Record<string, string>;
}

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined);

function classify(version: string | undefined, resolved: string | undefined, link: boolean): LockKind {
  if (link) return 'link';
  const probe = `${resolved ?? ''} ${version ?? ''}`;
  if (
    /^(git\+|git:|github:|gitlab:|bitbucket:|git@)/.test(resolved ?? '') ||
    /(^|\s)(git\+|git:|github:)/.test(probe)
  )
    return 'git';
  if (/^file:/.test(resolved ?? '') || /^file:/.test(version ?? '')) return 'file';
  if (/^https?:\/\//.test(resolved ?? '')) {
    // A tarball URL in `resolved` is the normal registry case; a non-registry-looking one is still "registry".
    return 'registry';
  }
  if (!resolved && /^https?:\/\//.test(version ?? '')) return 'remote';
  return resolved ? 'unknown' : 'registry';
}

function nameFromPath(p: string): string {
  const idx = p.lastIndexOf('node_modules/');
  return idx === -1 ? p : p.slice(idx + 'node_modules/'.length);
}

function parseV2(packages: Json): { entries: LockEntry[]; rootDeclared: Record<string, string> } {
  const entries: LockEntry[] = [];
  let rootDeclared: Record<string, string> = {};
  for (const [key, raw] of Object.entries(packages)) {
    if (!isObj(raw)) continue;
    if (key === '') {
      for (const s of ['dependencies', 'devDependencies', 'optionalDependencies']) {
        const d = raw[s];
        if (isObj(d)) for (const [n, r] of Object.entries(d)) if (typeof r === 'string') rootDeclared[n] = r;
      }
      continue;
    }
    const installName = nameFromPath(key);
    const link = raw.link === true;
    const realName = str(raw.name) ?? installName;
    const version = str(raw.version) ?? '';
    const resolved = str(raw.resolved);
    // Workspace members live outside node_modules (e.g. "packages/a") and are never registry packages.
    const inNodeModules = key.includes('node_modules/');
    entries.push({
      name: realName,
      version,
      path: key,
      ...(resolved ? { resolved } : {}),
      ...(str(raw.integrity) ? { integrity: str(raw.integrity) as string } : {}),
      dev: raw.dev === true,
      optional: raw.optional === true,
      peer: raw.peer === true,
      ...(realName !== installName ? { aliasOf: installName } : {}),
      kind: !inNodeModules ? 'link' : classify(version, resolved, link),
    });
  }
  rootDeclared = { ...rootDeclared };
  return { entries, rootDeclared };
}

function parseV1(deps: Json, prefix = ''): LockEntry[] {
  const out: LockEntry[] = [];
  for (const [name, raw] of Object.entries(deps)) {
    if (!isObj(raw)) continue;
    const rawVersion = str(raw.version) ?? '';
    const aliasMatch = /^npm:(.+)@(.+)$/.exec(rawVersion);
    const realName = aliasMatch ? (aliasMatch[1] as string) : name;
    const version = aliasMatch ? (aliasMatch[2] as string) : rawVersion;
    const resolved = str(raw.resolved);
    out.push({
      name: realName,
      version,
      path: `${prefix}${name}`,
      ...(resolved ? { resolved } : {}),
      ...(str(raw.integrity) ? { integrity: str(raw.integrity) as string } : {}),
      dev: raw.dev === true,
      optional: raw.optional === true,
      peer: false,
      ...(aliasMatch ? { aliasOf: name } : {}),
      kind: classify(rawVersion, resolved, false),
    });
    if (isObj(raw.dependencies)) out.push(...parseV1(raw.dependencies, `${prefix}${name}>`));
  }
  return out;
}

export function parsePackageLock(json: unknown): ParsedLock {
  if (!isObj(json)) throw new DepverifyError('package-lock.json must be a JSON object.', 'usage');
  const lv = json.lockfileVersion;
  if (typeof lv !== 'number')
    throw new DepverifyError('package-lock.json has no numeric lockfileVersion.', 'usage');
  if (lv < 1 || lv > 3) {
    throw new DepverifyError(
      `Unsupported lockfileVersion ${lv}. Supported: 1, 2, 3. Regenerate the lockfile with a supported npm.`,
      'usage',
    );
  }
  if (lv >= 2 && isObj(json.packages)) {
    const { entries, rootDeclared } = parseV2(json.packages);
    return { lockfileVersion: lv, entries, rootDeclared };
  }
  if (isObj(json.dependencies))
    return { lockfileVersion: lv, entries: parseV1(json.dependencies), rootDeclared: {} };
  if (lv >= 2) throw new DepverifyError('package-lock.json (v2/v3) has no "packages" map.', 'usage');
  return { lockfileVersion: lv, entries: [], rootDeclared: {} };
}

export async function readPackageLock(cwd: string): Promise<ParsedLock | undefined> {
  const file = path.join(cwd, 'package-lock.json');
  let raw: string;
  try {
    raw = await fs.readFile(file, 'utf8');
  } catch {
    return undefined;
  }
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch (err) {
    throw new DepverifyError('package-lock.json is not valid JSON.', 'usage', 2, { cause: err });
  }
  return parsePackageLock(json);
}

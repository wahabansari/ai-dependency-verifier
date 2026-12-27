import fs from 'node:fs/promises';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { DepverifyError } from '../core/errors.js';
import { readPackageLock, type LockEntry, type LockKind, type ParsedLock } from './package-lock.js';

export interface DeclaredRange {
  name: string;
  range: string;
}

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined);

function entry(
  name: string,
  version: string,
  entryPath: string,
  extra: { kind?: LockKind; integrity?: string; dev?: boolean; aliasOf?: string } = {},
): LockEntry {
  return {
    name,
    version,
    path: entryPath,
    dev: extra.dev ?? false,
    optional: false,
    peer: false,
    kind: extra.kind ?? 'registry',
    ...(extra.integrity ? { integrity: extra.integrity } : {}),
    ...(extra.aliasOf ? { aliasOf: extra.aliasOf } : {}),
  };
}

/** Split "name@rest" (scoped names keep their leading "@"). */
function splitAt(spec: string): { name: string; rest: string } | undefined {
  const at = spec.indexOf('@', 1);
  return at === -1 ? undefined : { name: spec.slice(0, at), rest: spec.slice(at + 1) };
}

// ------------------------------------------------------------------ pnpm

/** Drop peer suffixes: v6+ "1.0.0(react@18.0.0)", v5 "1.0.0_react@18.0.0". */
const stripPeers = (v: string): string => v.replace(/\(.*$/, '').replace(/_.*$/, '');

function pnpmKey(key: string): { name: string; version: string } | undefined {
  const k = key.replace(/^\//, '').replace(/\(.*$/, '');
  const modern = splitAt(k);
  if (modern && /^\d/.test(modern.rest)) return { name: modern.name, version: stripPeers(modern.rest) };
  // v5: "name/1.0.0" or "@scope/name/1.0.0"
  const slash = k.lastIndexOf('/');
  if (slash > 0) return { name: k.slice(0, slash), version: stripPeers(k.slice(slash + 1)) };
  return undefined;
}

export function parsePnpmLock(text: string): ParsedLock {
  const doc: unknown = parseYaml(text);
  if (!isObj(doc)) throw new DepverifyError('pnpm-lock.yaml must be a YAML mapping.', 'usage');
  const version = Number.parseFloat(String(doc.lockfileVersion));
  if (!(version >= 5 && version < 10))
    throw new DepverifyError(`Unsupported pnpm lockfileVersion ${String(doc.lockfileVersion)}.`, 'usage');
  const importer = isObj(doc.importers) && isObj(doc.importers['.']) ? (doc.importers['.'] as Json) : doc;

  // Direct dependencies of the root importer: resolved "name@version" -> declared name.
  const direct = new Map<string, { alias: string; dev: boolean }>();
  for (const section of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    const deps = importer[section];
    if (!isObj(deps)) continue;
    for (const [alias, raw] of Object.entries(deps)) {
      const resolved = isObj(raw) ? str(raw.version) : str(raw);
      if (!resolved || /^(link|file|workspace):/.test(resolved)) continue;
      const aliased = /^\d/.test(resolved) ? undefined : pnpmKey(resolved.replace(/^npm:/, ''));
      const name = aliased?.name ?? alias;
      const ver = aliased?.version ?? stripPeers(resolved);
      direct.set(`${name}@${ver}`, { alias, dev: section === 'devDependencies' });
    }
  }

  const entries: LockEntry[] = [];
  const seen = new Set<string>();
  for (const [key, raw] of Object.entries(isObj(doc.packages) ? doc.packages : {})) {
    const info = isObj(raw) ? raw : {};
    const resolution = isObj(info.resolution) ? info.resolution : {};
    const parsed = pnpmKey(key);
    const nonRegistry = str(resolution.repo) || resolution.type === 'git' || resolution.directory;
    const name = str(info.name) ?? parsed?.name ?? key;
    const ver = str(info.version) ?? parsed?.version ?? '';
    const id = `${name}@${ver}`;
    if (seen.has(id)) continue;
    seen.add(id);
    const d = direct.get(id);
    const integrity = str(resolution.integrity);
    entries.push(
      entry(name, ver, d ? `node_modules/${d.alias}` : `pnpm:${key}`, {
        kind: nonRegistry ? 'git' : 'registry',
        dev: d?.dev ?? info.dev === true,
        ...(integrity ? { integrity } : {}),
        ...(d && d.alias !== name ? { aliasOf: d.alias } : {}),
      }),
    );
  }
  return { lockfileVersion: version, entries, rootDeclared: {}, source: 'pnpm-lock.yaml' };
}

// ------------------------------------------------------------------ yarn

interface YarnBlock {
  keys: string[];
  version?: string;
  resolved?: string;
  integrity?: string;
  resolution?: string;
}

function parseYarnClassic(text: string): YarnBlock[] {
  const blocks: YarnBlock[] = [];
  let current: YarnBlock | undefined;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim() || line.startsWith('#')) continue;
    if (!line.startsWith(' ')) {
      const keys = line
        .replace(/:\s*$/, '')
        .split(',')
        .map((k) => k.trim().replace(/^"|"$/g, ''));
      current = { keys };
      blocks.push(current);
      continue;
    }
    const m = /^ {2}(version|resolved|integrity)\s+"?([^"]*)"?\s*$/.exec(line);
    if (m && current) current[m[1] as 'version' | 'resolved' | 'integrity'] = m[2]!;
  }
  return blocks;
}

function parseYarnBerry(text: string): YarnBlock[] {
  const doc: unknown = parseYaml(text);
  if (!isObj(doc)) return [];
  return Object.entries(doc)
    .filter(([key]) => key !== '__metadata')
    .map(([key, raw]) => {
      const info = isObj(raw) ? raw : {};
      return {
        keys: key.split(',').map((k) => k.trim()),
        ...(info.version !== undefined ? { version: String(info.version) } : {}),
        ...(str(info.resolution) ? { resolution: str(info.resolution) as string } : {}),
      };
    });
}

function yarnKind(b: YarnBlock): LockKind {
  const probe = `${b.resolution ?? ''} ${b.resolved ?? ''} ${b.keys.join(' ')}`;
  if (/@workspace:/.test(probe)) return 'link';
  if (/@(file|portal|link):/.test(probe)) return 'file';
  if (/git\+|\.git(#|$| )|@github:|#commit=|codeload\.github/.test(probe)) return 'git';
  return 'registry';
}

export function parseYarnLock(text: string, declared: DeclaredRange[]): ParsedLock {
  const berry = /^__metadata:/m.test(text);
  const blocks = berry ? parseYarnBerry(text) : parseYarnClassic(text);
  const wanted = new Map(declared.map((d) => [d.name, d.range]));
  const entries: LockEntry[] = [];
  const seen = new Set<string>();
  for (const b of blocks) {
    const first = splitAt(b.keys[0] ?? '');
    if (!first || !b.version) continue;
    const alias = /^npm:(.+)@[^@]*$/.exec(first.rest);
    const name = alias ? alias[1]! : first.name;
    const isDirect = b.keys.some((k) => {
      const p = splitAt(k);
      const range = p && wanted.get(p.name);
      return range !== undefined && (p!.rest === range || p!.rest === `npm:${range}`);
    });
    const id = `${name}@${b.version}`;
    if (!isDirect && seen.has(id)) continue;
    seen.add(id);
    entries.push(
      entry(name, b.version, isDirect ? `node_modules/${first.name}` : `yarn:${id}`, {
        kind: yarnKind(b),
        ...(b.integrity ? { integrity: b.integrity } : {}),
        ...(first.name !== name ? { aliasOf: first.name } : {}),
      }),
    );
  }
  return { lockfileVersion: berry ? 2 : 1, entries, rootDeclared: {}, source: 'yarn.lock' };
}

async function readText(file: string): Promise<string | undefined> {
  try {
    return await fs.readFile(file, 'utf8');
  } catch {
    return undefined;
  }
}

/** The project's lockfile: npm first, then pnpm, then yarn. */
export async function readAnyLock(cwd: string, declared: DeclaredRange[]): Promise<ParsedLock | undefined> {
  const npm = await readPackageLock(cwd);
  if (npm) return { ...npm, source: 'package-lock.json' };
  const readers: [string, (text: string) => ParsedLock][] = [
    ['pnpm-lock.yaml', parsePnpmLock],
    ['yarn.lock', (t) => parseYarnLock(t, declared)],
  ];
  for (const [file, parse] of readers) {
    const text = await readText(path.join(cwd, file));
    if (text === undefined) continue;
    try {
      return parse(text);
    } catch (err) {
      if (err instanceof DepverifyError) throw err;
      throw new DepverifyError(`${file} could not be parsed.`, 'usage', 2, { cause: err });
    }
  }
  return undefined;
}

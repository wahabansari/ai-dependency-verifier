import fs from 'node:fs/promises';
import path from 'node:path';
import type { ProjectHints } from './types.js';

const SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'] as const;

/** Reads (never writes) the project's package.json to tailor suggestions. Returns undefined if there is none. */
export async function loadProjectHints(cwd: string): Promise<ProjectHints | undefined> {
  let doc: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(await fs.readFile(path.join(cwd, 'package.json'), 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return undefined;
    doc = parsed as Record<string, unknown>;
  } catch {
    return undefined;
  }
  const declared = new Set<string>();
  for (const s of SECTIONS) {
    const sec = doc[s];
    if (sec && typeof sec === 'object') for (const k of Object.keys(sec)) declared.add(k);
  }
  const engines = doc.engines;
  const node = engines && typeof engines === 'object' ? (engines as Record<string, unknown>).node : undefined;
  const hasTsconfig = await fs
    .access(path.join(cwd, 'tsconfig.json'))
    .then(() => true)
    .catch(() => false);
  return {
    usesTypeScript: hasTsconfig || declared.has('typescript'),
    ...(typeof node === 'string' ? { nodeRange: node } : {}),
    declared: [...declared],
  };
}

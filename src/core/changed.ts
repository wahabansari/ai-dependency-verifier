import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { DepverifyError } from './errors.js';
import { parsePackageLock, type ParsedLock } from '../parser/package-lock.js';
import { parsePnpmLock, parseYarnLock, type DeclaredRange } from '../parser/other-locks.js';

const exec = promisify(execFile);
const SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies'] as const;

export interface Baseline {
  /** Declared name -> range at the base ref. */
  declared: Map<string, string>;
  /** "name@version" pairs present in the base lockfile. */
  locked: Set<string>;
}

/** Read one file as it was at `ref`; undefined if it did not exist there. Never touches the work tree. */
async function showAt(cwd: string, ref: string, file: string): Promise<string | undefined> {
  try {
    const { stdout } = await exec('git', ['-C', cwd, 'show', `${ref}:./${file}`], {
      maxBuffer: 64 * 1024 * 1024,
    });
    return stdout;
  } catch {
    return undefined;
  }
}

export async function loadBaseline(cwd: string, ref: string): Promise<Baseline> {
  if (ref.startsWith('-')) throw new DepverifyError(`Invalid git ref "${ref}".`, 'usage');
  try {
    await exec('git', ['-C', cwd, 'rev-parse', '--verify', '--quiet', `${ref}^{commit}`]);
  } catch {
    throw new DepverifyError(
      `--changed-only needs a git repository and an existing base ref; "${ref}" was not found (in CI use fetch-depth: 0).`,
      'usage',
    );
  }
  const declared = new Map<string, string>();
  const pkgText = await showAt(cwd, ref, 'package.json');
  if (pkgText) {
    try {
      const doc = JSON.parse(pkgText) as Record<string, Record<string, unknown> | undefined>;
      for (const s of SECTIONS)
        for (const [n, r] of Object.entries(doc[s] ?? {})) if (typeof r === 'string') declared.set(n, r);
    } catch {
      throw new DepverifyError(`package.json at ${ref} is not valid JSON.`, 'usage');
    }
  }
  const ranges: DeclaredRange[] = [...declared].map(([name, range]) => ({ name, range }));
  const readers: [string, (t: string) => ParsedLock][] = [
    ['package-lock.json', (t) => parsePackageLock(JSON.parse(t))],
    ['pnpm-lock.yaml', parsePnpmLock],
    ['yarn.lock', (t) => parseYarnLock(t, ranges)],
  ];
  const locked = new Set<string>();
  for (const [file, parse] of readers) {
    const text = await showAt(cwd, ref, file);
    if (text === undefined) continue;
    try {
      for (const e of parse(text).entries) locked.add(`${e.name}@${e.version}`);
    } catch {
      // An unreadable old lockfile just means everything counts as changed (the safe direction).
    }
    break;
  }
  return { declared, locked };
}

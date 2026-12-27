import { spawn } from 'node:child_process';
import path from 'node:path';
import { pathExists } from '../utils/filesystem.js';
import { DepverifyError } from './errors.js';

export type PackageManager = 'npm' | 'pnpm' | 'yarn';

export async function detectPackageManager(cwd: string): Promise<PackageManager> {
  if (await pathExists(path.join(cwd, 'pnpm-lock.yaml'))) return 'pnpm';
  if (await pathExists(path.join(cwd, 'yarn.lock'))) return 'yarn';
  return 'npm';
}

export interface InstallOptions {
  dev?: boolean;
  /** Lifecycle scripts are disabled unless the user explicitly asks for them. */
  runScripts?: boolean;
}

export function installArgs(pm: PackageManager, specs: string[], opts: InstallOptions = {}): string[] {
  const verb = pm === 'npm' ? 'install' : 'add';
  const exact = pm === 'yarn' ? '--exact' : '--save-exact';
  const dev = opts.dev ? [pm === 'yarn' ? '--dev' : '--save-dev'] : [];
  const noScripts = opts.runScripts ? [] : ['--ignore-scripts'];
  return [verb, exact, ...dev, ...noScripts, ...specs];
}

/** Only "name@exact.version" may ever reach the shell. */
const SAFE_SPEC = /^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*@\d+\.\d+\.\d+(-[\w.-]+)?(\+[\w.-]+)?$/i;

export type Runner = (command: string, args: string[], cwd: string) => Promise<number>;

export const spawnRunner: Runner = (command, args, cwd) =>
  new Promise((resolve, reject) => {
    // Windows needs a shell for the .cmd shims; arguments are restricted to SAFE_SPEC and fixed flags.
    const child =
      process.platform === 'win32'
        ? spawn([command, ...args].join(' '), { cwd, stdio: 'inherit', shell: true })
        : spawn(command, args, { cwd, stdio: 'inherit' });
    child.on('error', reject);
    child.on('close', (code) => resolve(code ?? 1));
  });

export async function installExact(
  cwd: string,
  specs: string[],
  opts: InstallOptions,
  run: Runner = spawnRunner,
): Promise<{ command: string; code: number }> {
  const bad = specs.find((s) => !SAFE_SPEC.test(s));
  if (bad) throw new DepverifyError(`Refusing to install unexpected spec "${bad}".`, 'usage');
  const pm = await detectPackageManager(cwd);
  const args = installArgs(pm, specs, opts);
  return { command: `${pm} ${args.join(' ')}`, code: await run(pm, args, cwd) };
}

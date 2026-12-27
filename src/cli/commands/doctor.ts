import fs from 'node:fs/promises';
import path from 'node:path';
import type { Context } from '../../core/context.js';
import { errorMessage } from '../../core/errors.js';
import { CONFIG_FILE } from '../../policy/thresholds.js';
import { pathExists } from '../../utils/filesystem.js';

export interface DoctorCheck {
  name: string;
  ok: boolean;
  detail: string;
  /** Environment problems (exit 2) vs service problems (exit 3). */
  kind: 'env' | 'service' | 'info';
}

export interface DoctorResult {
  checks: DoctorCheck[];
  text: string;
  exitCode: number;
}

export async function runDoctor(ctx: Context, cwd: string): Promise<DoctorResult> {
  const checks: DoctorCheck[] = [];
  const major = Number(process.versions.node.split('.')[0]);
  checks.push({
    name: 'Node.js',
    ok: major >= 22,
    detail: `v${process.versions.node} (requires >= 22)`,
    kind: 'env',
  });
  checks.push({ name: 'depverify', ok: true, detail: `v${ctx.toolVersion}`, kind: 'info' });

  if (ctx.opts.offline) {
    checks.push({ name: 'Network', ok: true, detail: 'skipped (--offline)', kind: 'info' });
  } else {
    const ping = async (name: string, url: string, init?: RequestInit): Promise<void> => {
      const started = Date.now();
      try {
        const res = await ctx.http.fetchWithRetry(url, init);
        void res.body?.cancel().catch(() => {});
        checks.push({
          name,
          ok: res.ok,
          detail: `HTTP ${res.status} in ${Date.now() - started} ms`,
          kind: 'service',
        });
      } catch (err) {
        checks.push({ name, ok: false, detail: errorMessage(err), kind: 'service' });
      }
    };
    await ping('npm registry', `${ctx.registry.base}/-/ping`);
    await ping('OSV.dev', 'https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        queries: [{ package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.21' }],
      }),
    });
  }

  const stats = await ctx.cache.stats();
  let writable = true;
  try {
    await fs.mkdir(ctx.cache.dir, { recursive: true });
    await fs.access(ctx.cache.dir, fs.constants.W_OK);
  } catch {
    writable = false;
  }
  checks.push({
    name: 'Cache',
    ok: writable || ctx.cache.disabled,
    detail: `${ctx.cache.dir} (${stats.entries} entries, ${stats.bytes} bytes${ctx.cache.disabled ? ', disabled' : ''}${writable ? '' : ', NOT writable'})`,
    kind: 'env',
  });

  const resolved = path.resolve(cwd);
  const hasPkg = await pathExists(path.join(resolved, 'package.json'));
  let lockFile: string | undefined;
  for (const f of ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock'])
    if (await pathExists(path.join(resolved, f))) {
      lockFile = f;
      break;
    }
  const hasCfg = await pathExists(path.join(resolved, CONFIG_FILE));
  checks.push({
    name: 'Project',
    ok: true,
    detail: `${resolved}: package.json ${hasPkg ? 'found' : 'not found'}, lockfile ${lockFile ?? 'not found'}, ${CONFIG_FILE} ${hasCfg ? 'found' : 'not found (defaults)'}`,
    kind: 'info',
  });

  const envBad = checks.some((c) => !c.ok && c.kind === 'env');
  const svcBad = checks.some((c) => !c.ok && c.kind === 'service');
  const text = [
    'depverify doctor',
    '',
    ...checks.map((c) => `${c.ok ? '[ok]  ' : '[FAIL]'} ${c.name}: ${c.detail}`),
    '',
    envBad
      ? 'Environment problems found.'
      : svcBad
        ? 'Some external services are unreachable.'
        : 'Everything looks good.',
    '',
  ].join('\n');
  return { checks, text, exitCode: envBad ? 2 : svcBad ? 3 : 0 };
}

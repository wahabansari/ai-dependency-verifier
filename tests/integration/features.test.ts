import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { packagesFromEdit } from '../../src/cli/commands/guard-edit.js';
import { main, type MainDeps } from '../../src/cli/main.js';
import { licenseAllowed } from '../../src/core/checks-policy.js';
import { installArgs, installExact } from '../../src/core/installer.js';
import { runScan, runVerify } from '../../src/core/orchestrator.js';
import { handleMessage } from '../../src/mcp/server.js';
import { parsePnpmLock, parseYarnLock } from '../../src/parser/other-locks.js';
import { verifyProvenance, npmPurl } from '../../src/security/provenance-verify.js';
import { silentLogger } from '../../src/utils/logger.js';
import { testContext, tmpDir } from '../helpers/ctx.js';
import { json, MockNpm } from '../helpers/mock-npm.js';

function mock() {
  return new MockNpm()
    .add('good', { versions: { '1.0.0': {}, '1.1.0': {} }, tags: { latest: '1.1.0' } })
    .add('gpl', { versions: { '1.0.0': { pkg: { license: 'GPL-3.0-only' } } } })
    .add('fresh', { versions: { '1.0.0': { published: new Date().toISOString() } } })
    .add('risky', { versions: { '1.0.0': {}, '1.0.1': {} }, tags: { latest: '1.0.1' } })
    .addVuln('risky', '1.0.0', { id: 'GHSA-r', severityLabel: 'CRITICAL', fixed: '1.0.1' });
}

function project(files: Record<string, string>): string {
  const dir = tmpDir();
  for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), text);
  return dir;
}

const pkgJson = (dependencies: Record<string, string>) =>
  JSON.stringify({ name: 'p', version: '1.0.0', dependencies });

async function cli(args: string[], npm: MockNpm, extra: Partial<MainDeps> = {}) {
  let out = '';
  let err = '';
  const code = await main(args, {
    overrides: {
      fetchImpl: npm.fetch,
      sleep: async () => {},
      cacheDir: tmpDir(),
      retries: 1,
      log: silentLogger,
    },
    stdout: (s) => void (out += s),
    stderr: (s) => void (err += s),
    env: {},
    isTTY: false,
    ...extra,
  });
  return { code, out, err };
}

const rules = async (specs: string[], policy = {}) =>
  (await runVerify(specs, await testContext(mock(), {}, policy))).findings.map(
    (f) => `${f.rule}:${f.status}`,
  );

describe('cooldown and license policy', () => {
  it('warns on a brand-new release and blocks when configured', async () => {
    expect(await rules(['fresh@1.0.0'])).toContain('version.too-new:WARN');
    expect(await rules(['fresh@1.0.0'], { cooldownAction: 'block' })).toContain('version.too-new:BLOCK');
    expect(await rules(['good@1.0.0'])).not.toContain('version.too-new:WARN');
  });

  it('evaluates SPDX expressions', () => {
    expect(licenseAllowed('MIT OR GPL-3.0-only', [], ['GPL-3.0-only'])).toBe(true);
    expect(licenseAllowed('MIT AND GPL-3.0-only', [], ['GPL-3.0-only'])).toBe(false);
    expect(licenseAllowed('Apache-2.0', ['MIT'], [])).toBe(false);
  });

  it('reports a denied license', async () => {
    expect(await rules(['gpl@1.0.0'], { blockedLicenses: ['GPL-3.0-only'] })).toContain(
      'license.denied:WARN',
    );
  });
});

describe('pnpm and yarn lockfiles', () => {
  it('reads pnpm v9 and marks direct dependencies', () => {
    const lock = parsePnpmLock(
      [
        "lockfileVersion: '9.0'",
        'importers:',
        '  .:',
        '    dependencies:',
        '      good:',
        '        specifier: ^1.0.0',
        '        version: 1.0.0',
        'packages:',
        '  good@1.0.0:',
        '    resolution: {integrity: sha512-abc}',
        "  '@sc/deep@2.0.0':",
        '    resolution: {integrity: sha512-def}',
      ].join('\n'),
    );
    expect(lock.entries.map((e) => `${e.name}@${e.version} ${e.path}`)).toEqual([
      'good@1.0.0 node_modules/good',
      '@sc/deep@2.0.0 pnpm:@sc/deep@2.0.0',
    ]);
  });

  it('reads yarn classic and berry', () => {
    const declared = [{ name: 'good', range: '^1.0.0' }];
    const classic = parseYarnLock('"good@^1.0.0":\n  version "1.0.0"\n  integrity sha512-abc\n', declared);
    const berry = parseYarnLock(
      '__metadata:\n  version: 8\n"good@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "good@npm:1.0.0"\n',
      declared,
    );
    for (const lock of [classic, berry])
      expect(lock.entries[0]).toMatchObject({ name: 'good', version: '1.0.0', path: 'node_modules/good' });
  });

  it('scan uses pnpm-lock.yaml when there is no npm lockfile', async () => {
    const dir = project({
      'package.json': pkgJson({ risky: '^1.0.0' }),
      'pnpm-lock.yaml':
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      risky:\n        specifier: ^1.0.0\n        version: 1.0.0\npackages:\n  risky@1.0.0: {}\n",
    });
    const report = await runScan(await testContext(mock(), { cwd: dir }));
    expect(report.findings.some((f) => f.rule === 'vuln.advisory' && f.version === '1.0.0')).toBe(true);
  });
});

describe('scan --changed-only', () => {
  it('checks only what changed since the base ref', async () => {
    const dir = project({ 'package.json': pkgJson({ risky: '1.0.0' }) });
    const git = (...args: string[]) =>
      execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@example.test', ...args]);
    git('init', '-q');
    git('add', '.');
    git('commit', '-qm', 'base');
    fs.writeFileSync(path.join(dir, 'package.json'), pkgJson({ risky: '1.0.0', good: '1.0.0' }));
    const report = await runScan(await testContext(mock(), { cwd: dir, changedSince: 'HEAD' }));
    expect(report.packages.map((p) => p.name)).toEqual(['good']);
  });

  it('fails clearly for an unknown ref', async () => {
    const dir = project({ 'package.json': pkgJson({}) });
    await expect(runScan(await testContext(mock(), { cwd: dir, changedSince: 'nope' }))).rejects.toThrow(
      /base ref/,
    );
  });
});

describe('guard on package.json edits', () => {
  it('extracts only newly added dependencies', async () => {
    const dir = project({ 'package.json': pkgJson({ good: '1.0.0' }) });
    const found = await packagesFromEdit(
      {
        file_path: 'package.json',
        old_string: '"good":"1.0.0"',
        new_string: '"good":"1.0.0","fake":"^2.0.0"',
      },
      dir,
    );
    expect(found.specs).toEqual(['fake@^2.0.0']);
    expect(await packagesFromEdit({ file_path: 'other.json', content: '{}' }, dir)).toEqual({
      specs: [],
      ignored: [],
    });
  });

  it('blocks a hook edit that adds a non-existent package', async () => {
    const dir = project({ 'package.json': pkgJson({}) });
    const input = JSON.stringify({
      tool_name: 'Write',
      tool_input: {
        file_path: path.join(dir, 'package.json'),
        content: pkgJson({ 'does-not-exist': '1.0.0' }),
      },
    });
    const r = await cli(['guard', '--cwd', dir], mock(), { readStdin: async () => input });
    expect(r.code).toBe(2);
  });
});

describe('add and fix', () => {
  const calls: string[][] = [];
  const runInstall = async (command: string, args: string[]) => (calls.push([command, ...args]), 0);

  it('builds safe install arguments and rejects odd specs', async () => {
    expect(installArgs('pnpm', ['a@1.0.0'])).toEqual(['add', '--save-exact', '--ignore-scripts', 'a@1.0.0']);
    await expect(installExact(tmpDir(), ['a@1.0.0 & calc'], {}, runInstall)).rejects.toThrow(/Refusing/);
  });

  it('installs only a verified exact version', async () => {
    calls.length = 0;
    const dir = project({ 'package.json': pkgJson({}) });
    const ok = await cli(['add', 'good@^1.0.0', '--cwd', dir, '--alternatives', 'never'], mock(), {
      runInstall,
    });
    expect(ok.code).toBe(0);
    expect(calls).toEqual([['npm', 'install', '--save-exact', '--ignore-scripts', 'good@1.1.0']]);
    const bad = await cli(['add', 'risky@1.0.0', '--yes', '--cwd', dir], mock(), { runInstall });
    expect(bad.code).toBe(1);
    expect(calls).toHaveLength(1);
  });

  it('plans a fix without changing anything, and applies it only with --write', async () => {
    calls.length = 0;
    const dir = project({ 'package.json': pkgJson({ risky: '1.0.0' }) });
    const plan = await cli(['fix', '--cwd', dir], mock(), { runInstall });
    expect(plan.out).toContain('1.0.0 -> 1.0.1');
    expect(calls).toHaveLength(0);
    await cli(['fix', '--write', '--cwd', dir], mock(), { runInstall });
    expect(calls[0]).toContain('risky@1.0.1');
  });
});

describe('mcp server', () => {
  const make = async () => testContext(mock());
  const send = (msg: object) => handleMessage(JSON.stringify(msg), make, '0.0.0');

  it('lists tools, verifies, and reports protocol errors', async () => {
    expect(JSON.stringify(await send({ id: 1, method: 'tools/list' }))).toContain('verify_packages');
    const call = await send({
      id: 2,
      method: 'tools/call',
      params: {
        name: 'verify_packages',
        arguments: { packages: ['nope-pkg'], code: "import x from 'nope-pkg';" },
      },
    });
    expect(JSON.stringify(call)).toContain('BLOCKED');
    expect(await send({ method: 'notifications/initialized' })).toBeUndefined();
    expect(JSON.stringify(await send({ id: 3, method: 'nope' }))).toContain('-32601');
    expect(JSON.stringify(await handleMessage('{', make, '0'))).toContain('-32700');
  });
});

describe('private registry', () => {
  it('does not send private package names to OSV', async () => {
    const npm = mock();
    const ctx = await testContext(
      npm,
      {},
      {},
      {
        npmrc: { scopes: new Map([['@acme', 'https://npm.acme.test']]), auth: new Map() },
      },
    );
    npm.overrides.set('https://npm.acme.test/@acme%2Fui', () => json({ error: 'no' }, 404));
    await runVerify(['@acme/ui'], ctx);
    expect(npm.calls.some((c) => c.url.includes('api.osv.dev'))).toBe(false);
  });
});

describe('provenance verification', () => {
  const sha = Buffer.alloc(64, 7);
  const integrity = `sha512-${sha.toString('base64')}`;
  const doc = (digest: string) => ({
    attestations: [
      {
        predicateType: 'https://slsa.dev/provenance/v1',
        bundle: {
          dsseEnvelope: {
            payload: Buffer.from(
              JSON.stringify({ subject: [{ name: npmPurl('@a/b', '1.0.0'), digest: { sha512: digest } }] }),
            ).toString('base64'),
          },
        },
      },
    ],
  });
  const good = async () => ({ identity: { subjectAlternativeName: 'repo' } });

  it('needs both a valid signature and a matching digest', async () => {
    const run = (digest: string, verifier: () => Promise<object>) =>
      verifyProvenance(doc(digest), '@a/b', '1.0.0', integrity, verifier);
    expect((await run(sha.toString('hex'), good)).state).toBe('VERIFIED');
    expect((await run('00', good)).state).toBe('INVALID');
    const failing = (name: string) => async () => {
      throw Object.assign(new Error('x'), { name });
    };
    expect((await run(sha.toString('hex'), failing('VerificationError'))).state).toBe('INVALID');
    expect((await run(sha.toString('hex'), failing('TUFError'))).state).toBe('UNKNOWN');
    expect((await verifyProvenance({}, '@a/b', '1.0.0', integrity, good)).state).toBe('UNKNOWN');
  });

  it('never reports verified when the attestation cannot be fetched', async () => {
    const npm = mock().add('att', { versions: { '1.0.0': { attestations: true } } });
    const report = await runVerify(['att@1.0.0'], await testContext(npm, { verifyProvenance: true }));
    expect(report.findings.map((f) => f.rule)).toContain('provenance.unverified');
  });
});

describe('PyPI', () => {
  const pypi = () => {
    const npm = mock();
    npm.overrides.set('https://pypi.org/pypi/demo/json', () =>
      json({
        info: { version: '2.0.0' },
        releases: { '2.0.0': [{ yanked: true, upload_time_iso_8601: new Date().toISOString() }] },
      }),
    );
    npm.overrides.set('https://pypi.org/pypi/ghost/json', () => json({}, 404));
    return npm;
  };

  it('reports yanked, young and missing packages', async () => {
    const run = async (spec: string) =>
      (await runVerify([spec], await testContext(pypi()))).findings.map((f) => f.rule);
    expect(await run('pypi:demo')).toEqual(expect.arrayContaining(['version.yanked', 'version.too-new']));
    expect(await run('pypi:ghost')).toContain('package.not-found');
    expect(await run('pypi:demo==9.9.9')).toContain('version.missing');
    expect(await run('pypi:demo>=1')).toContain('spec.invalid');
  });

  it('is never installed by add', async () => {
    const calls: unknown[] = [];
    const r = await cli(['add', 'pypi:demo', '--yes'], pypi(), {
      runInstall: async () => (calls.push(1), 0),
    });
    expect(r.code).toBe(1);
    expect(calls).toHaveLength(0);
  });
});

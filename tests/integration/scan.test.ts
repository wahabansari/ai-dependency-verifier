import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runScan } from '../../src/core/orchestrator.js';
import { MockNpm } from '../helpers/mock-npm.js';
import { testContext, tmpDir } from '../helpers/ctx.js';

function project(files: Record<string, string | object>): string {
  const dir = tmpDir('depverify-proj-');
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(dir, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, typeof content === 'string' ? content : JSON.stringify(content, null, 2));
  }
  return dir;
}
function hashTree(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (d: string) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, e.name);
      if (e.isDirectory()) walk(full);
      else out[path.relative(dir, full)] = createHash('sha256').update(fs.readFileSync(full)).digest('hex');
    }
  };
  walk(dir);
  return out;
}
const rules = (r: { findings: { rule: string }[] }) => r.findings.map((f) => f.rule);

function npmWith() {
  const npm = new MockNpm()
    .add('alpha', {
      versions: {
        '1.0.0': {
          pkg: { main: 'i.js', types: 'i.d.ts' },
          files: { 'i.js': 'exports.go = 1;', 'i.d.ts': 'export declare const go: number;' },
        },
        '1.1.0': {},
      },
    })
    .add('beta', { versions: { '2.0.0': { pkg: { scripts: { postinstall: 'node-gyp rebuild' } } } } })
    .add('trans', { versions: { '0.5.0': {} } })
    .add('@s/scoped', { versions: { '1.0.0': {} } });
  return npm;
}
const lockV3 = (npm: MockNpm, extra: Record<string, unknown> = {}) => {
  const integ = (n: string, v: string) => (JSON.parse(JSON.stringify(npm)) && undefined, n + v);
  void integ;
  return {
    name: 'proj',
    lockfileVersion: 3,
    packages: {
      '': {
        name: 'proj',
        dependencies: { alpha: '^1.0.0', '@s/scoped': '1.0.0' },
        devDependencies: { beta: '2.0.0' },
      },
      'node_modules/alpha': {
        version: '1.0.0',
        resolved: 'https://registry.npmjs.org/alpha/-/alpha-1.0.0.tgz',
      },
      'node_modules/beta': {
        version: '2.0.0',
        dev: true,
        resolved: 'https://registry.npmjs.org/beta/-/beta-2.0.0.tgz',
      },
      'node_modules/@s/scoped': {
        version: '1.0.0',
        resolved: 'https://registry.npmjs.org/@s/scoped/-/scoped-1.0.0.tgz',
      },
      'node_modules/trans': {
        version: '0.5.0',
        resolved: 'https://registry.npmjs.org/trans/-/trans-0.5.0.tgz',
      },
      ...extra,
    },
  };
};
const pkgJson = {
  name: 'proj',
  version: '1.0.0',
  dependencies: { alpha: '^1.0.0', '@s/scoped': '1.0.0' },
  devDependencies: { beta: '2.0.0' },
};

describe('scan', () => {
  it('scans a project with a v3 lockfile: direct details + OSV on the whole graph', async () => {
    const npm = npmWith().addVuln('trans', '0.5.0', {
      id: 'GHSA-trans',
      cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    });
    const dir = project({
      'package.json': pkgJson,
      'package-lock.json': lockV3(npm),
      'src/index.ts': 'import { go } from "alpha";\nimport { nope } from "alpha";',
    });
    const r = await runScan(testContext(npm, { cwd: dir }));
    expect(r.packages.map((p) => p.name).sort()).toEqual(['@s/scoped', 'alpha', 'beta']);
    // transitive vulnerability found through the lockfile graph
    const vuln = r.findings.find((f) => f.rule === 'vuln.advisory')!;
    expect(vuln).toMatchObject({ package: 'trans', version: '0.5.0', status: 'BLOCK' });
    expect(vuln.evidence.join('\n')).toMatch(/transitive/);
    // import checks against locked version 1.0.0
    expect(r.findings.filter((f) => f.rule === 'import.incompatible')).toHaveLength(1);
    expect(r.findings.find((f) => f.rule === 'import.incompatible')!.location).toMatchObject({
      file: 'src/index.ts',
      line: 2,
    });
    expect(r.stats.vulnerabilityQueries).toBe(4);
    expect(r.exitCode).toBe(1);
    // beta (install script) got a tarball inspection; scoped (no imports, no scripts) did not
    expect(npm.calls.some((c) => c.url.endsWith('beta-2.0.0.tgz'))).toBe(true);
    expect(npm.calls.some((c) => c.url.includes('scoped-1.0.0.tgz'))).toBe(false);
  });
  it('verifies the LOCKED version, not the range', async () => {
    const npm = npmWith();
    const dir = project({ 'package.json': pkgJson, 'package-lock.json': lockV3(npm) });
    const r = await runScan(testContext(npm, { cwd: dir }));
    expect(r.packages.find((p) => p.name === 'alpha')!.version).toBe('1.0.0');
  });
  it('supports lockfile v1 and v2', async () => {
    const npm = npmWith();
    const v1 = {
      lockfileVersion: 1,
      dependencies: {
        alpha: {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/alpha/-/alpha-1.0.0.tgz',
          dependencies: {
            trans: { version: '0.5.0', resolved: 'https://registry.npmjs.org/trans/-/trans-0.5.0.tgz' },
          },
        },
      },
    };
    const dir1 = project({
      'package.json': { name: 'p', dependencies: { alpha: '^1.0.0' } },
      'package-lock.json': v1,
    });
    const r1 = await runScan(testContext(npm, { cwd: dir1 }));
    expect(r1.stats.lockfileVersion).toBe(1);
    expect(r1.stats.vulnerabilityQueries).toBe(2);
    const dir2 = project({
      'package.json': { name: 'p', dependencies: { alpha: '^1.0.0' } },
      'package-lock.json': { ...lockV3(npm), lockfileVersion: 2, dependencies: {} },
    });
    expect((await runScan(testContext(npm, { cwd: dir2 }))).stats.lockfileVersion).toBe(2);
  });
  it('without a lockfile: warns, resolves ranges via registry, checks direct deps only', async () => {
    const npm = npmWith();
    const dir = project({ 'package.json': pkgJson });
    const r = await runScan(testContext(npm, { cwd: dir }));
    expect(r.findings.find((f) => f.rule === 'lock.missing')).toMatchObject({ status: 'WARN' });
    expect(r.packages.find((p) => p.name === 'alpha')!.version).toBe('1.1.0');
    expect(r.stats.lockfileVersion).toBe('none');
    expect(r.stats.vulnerabilityQueries).toBe(3);
  });
  it('flags hallucinated and undeclared imports found in source', async () => {
    const npm = npmWith();
    const dir = project({
      'package.json': pkgJson,
      'package-lock.json': lockV3(npm),
      'src/a.ts':
        'import { x } from "totally-made-up-lib";\nimport t from "trans";\nimport "node:fs"; import "./local"; import "@types/node";',
      'src/b.js': 'const y = require("@s/scoped");',
    });
    const r = await runScan(testContext(npm, { cwd: dir }));
    expect(r.findings.find((f) => f.rule === 'package.not-found')).toMatchObject({
      package: 'totally-made-up-lib',
      status: 'BLOCK',
      location: { file: 'src/a.ts', line: 1 },
    });
    expect(r.findings.find((f) => f.rule === 'import.undeclared')).toMatchObject({
      package: 'trans',
      status: 'WARN',
    });
    expect(r.exitCode).toBe(1);
  });
  it('--source limits the scanned source tree and tsconfig paths aliases are ignored', async () => {
    const npm = npmWith();
    const dir = project({
      'package.json': pkgJson,
      'package-lock.json': lockV3(npm),
      'tsconfig.json': JSON.stringify({ compilerOptions: { paths: { '@app/*': ['src/*'] } } }),
      'src/a.ts': 'import { z } from "@app/util"; import { go } from "alpha";',
      'other/b.ts': 'import { q } from "ghost-package";',
    });
    const r = await runScan(testContext(npm, { cwd: dir, source: 'src' }));
    expect(r.findings.some((f) => f.package === 'ghost-package')).toBe(false);
    expect(r.findings.some((f) => f.package === '@app/util')).toBe(false);
    expect(r.findings.some((f) => f.rule === 'import.compatible')).toBe(true);
  });
  it('BLOCKs when the lockfile integrity differs from the registry', async () => {
    const npm = npmWith();
    const lock = lockV3(npm);
    (lock.packages['node_modules/alpha'] as Record<string, unknown>).integrity =
      'sha512-' + Buffer.alloc(64, 9).toString('base64');
    const dir = project({ 'package.json': pkgJson, 'package-lock.json': lock });
    const r = await runScan(testContext(npm, { cwd: dir }));
    expect(r.findings.find((f) => f.rule === 'integrity.mismatch')).toMatchObject({
      status: 'BLOCK',
      package: 'alpha',
    });
    expect(r.exitCode).toBe(1);
  });
  it('SKIPPED (not "verified") for git, file and workspace dependencies', async () => {
    const npm = npmWith();
    const lock = lockV3(npm, {
      'node_modules/gitdep': { version: '1.0.0', resolved: 'git+ssh://git@github.com/u/r.git#abc' },
      'node_modules/ws-pkg': { resolved: 'packages/ws-pkg', link: true },
      'packages/ws-pkg': { name: 'ws-pkg', version: '1.0.0' },
      'node_modules/filedep': { version: '1.0.0', resolved: 'file:../x' },
    });
    const dir = project({
      'package.json': {
        ...pkgJson,
        dependencies: {
          ...pkgJson.dependencies,
          gitdep: 'github:u/r',
          'ws-pkg': 'workspace:*',
          filedep: 'file:../x',
        },
      },
      'package-lock.json': lock,
    });
    const r = await runScan(testContext(npm, { cwd: dir }));
    const skipped = r.findings
      .filter((f) => f.rule === 'spec.unsupported')
      .map((f) => f.package)
      .sort();
    expect(skipped).toEqual(expect.arrayContaining(['filedep', 'gitdep', 'ws-pkg']));
    expect(r.findings.filter((f) => f.rule === 'spec.unsupported').every((f) => f.status === 'SKIPPED')).toBe(
      true,
    );
  });
  it('warns about package.json / lockfile mismatches', async () => {
    const npm = npmWith();
    const dir = project({
      'package.json': { name: 'p', dependencies: { alpha: '^2.0.0', beta: '1.0.0' } },
      'package-lock.json': lockV3(npm),
    });
    const r = await runScan(testContext(npm, { cwd: dir }));
    const mism = r.findings.filter((f) => f.rule === 'lock.mismatch');
    expect(mism.map((f) => f.package).sort()).toEqual(['alpha', 'beta']);
  });
  it('rejects bad project inputs with usage errors', async () => {
    const npm = npmWith();
    await expect(runScan(testContext(npm, { cwd: tmpDir() }))).rejects.toMatchObject({ exitCode: 2 });
    await expect(
      runScan(testContext(npm, { cwd: project({ 'package.json': '{oops' }) })),
    ).rejects.toMatchObject({ exitCode: 2 });
    await expect(
      runScan(testContext(npm, { cwd: project({ 'package.json': pkgJson, 'package-lock.json': '{oops' }) })),
    ).rejects.toMatchObject({ exitCode: 2 });
    await expect(
      runScan(
        testContext(npm, {
          cwd: project({ 'package.json': pkgJson, 'package-lock.json': { lockfileVersion: 9 } }),
        }),
      ),
    ).rejects.toMatchObject({ exitCode: 2 });
  });
  it('NEVER modifies the scanned project (hash comparison; no node_modules, no scripts run)', async () => {
    const npm = npmWith();
    const dir = project({
      'package.json': pkgJson,
      'package-lock.json': lockV3(npm),
      'src/a.ts': 'import { go } from "alpha";',
      'node_modules/keep/index.js': 'x',
    });
    const before = hashTree(dir);
    await runScan(testContext(npm, { cwd: dir }));
    await runScan(testContext(npm, { cwd: dir, offline: true }));
    expect(hashTree(dir)).toEqual(before);
    expect(rules({ findings: [] })).toEqual([]);
  });
  it('transitive OSV outage makes the whole scan INCOMPLETE (exit 3)', async () => {
    const npm = npmWith();
    npm.osvDown = 503;
    const dir = project({ 'package.json': pkgJson, 'package-lock.json': lockV3(npm) });
    const r = await runScan(testContext(npm, { cwd: dir }));
    expect(r.result).toBe('INCOMPLETE');
    expect(r.exitCode).toBe(3);
  });
});

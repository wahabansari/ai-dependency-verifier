import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const IS_WIN = process.platform === 'win32';
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'depverify-smoke-'));
const cacheDir = path.join(work, 'cache');
let bin = '';
let entry = '';

function run(
  cmd: string,
  args: string[],
  opts: { cwd?: string; env?: NodeJS.ProcessEnv; shell?: boolean } = {},
) {
  const r = spawnSync(cmd, args, {
    cwd: opts.cwd ?? work,
    encoding: 'utf8',
    shell: opts.shell ?? false,
    env: { ...process.env, DEPVERIFY_CACHE_DIR: cacheDir, ...opts.env },
    timeout: 200_000,
  });
  return { code: r.status, out: r.stdout ?? '', err: r.stderr ?? '' };
}
// Run the installed package's entry point directly (no shell: cmd.exe would treat `^` as an escape).
const dv = (args: string[], opts: { cwd?: string; env?: NodeJS.ProcessEnv } = {}) =>
  run(process.execPath, [entry, ...args], opts);

function hashTree(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (d: string): void => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, e.name);
      if (e.isDirectory()) walk(full);
      else out[path.relative(dir, full)] = createHash('sha256').update(fs.readFileSync(full)).digest('hex');
    }
  };
  walk(dir);
  return out;
}

beforeAll(() => {
  // Smoke 1: build, pack, install into a clean project.
  const pack = run('npm', ['pack', '--json', '--ignore-scripts', '--pack-destination', work], {
    cwd: ROOT,
    shell: IS_WIN,
  });
  expect(pack.code, pack.err).toBe(0);
  // npm <= 10 prints an array, newer npm prints an object keyed by package name.
  const parsed = JSON.parse(pack.out) as unknown;
  const info = (Array.isArray(parsed) ? parsed[0] : Object.values(parsed as object)[0]) as {
    filename: string;
    files: { path: string }[];
  };
  (globalThis as { __packFiles?: string[] }).__packFiles = info.files.map((f) => f.path);
  const project = path.join(work, 'clean-project');
  fs.mkdirSync(project);
  fs.writeFileSync(
    path.join(project, 'package.json'),
    JSON.stringify({ name: 'clean', version: '1.0.0', private: true }),
  );
  const install = run(
    'npm',
    ['install', path.join(work, info.filename), '--ignore-scripts', '--no-audit', '--no-fund'],
    { cwd: project, shell: IS_WIN },
  );
  expect(install.code, install.err).toBe(0);
  bin = path.join(project, 'node_modules', '.bin', IS_WIN ? 'depverify.cmd' : 'depverify');
  expect(fs.existsSync(bin)).toBe(true);
  entry = path.join(project, 'node_modules', 'ai-dependency-verifier', 'dist', 'cli', 'index.js');
  expect(fs.existsSync(entry)).toBe(true);
});

afterAll(() => fs.rmSync(work, { recursive: true, force: true }));

describe('smoke: packaging', () => {
  it('ships only the intended files', () => {
    const files = (globalThis as { __packFiles?: string[] }).__packFiles!;
    expect(files).toEqual(
      expect.arrayContaining(['dist/cli/index.js', 'package.json', 'README.md', 'LICENSE']),
    );
    expect(
      files.filter(
        (f) =>
          /^(src|tests|examples|\.github)\//.test(f) ||
          /(^|\/)\.env/.test(f) ||
          f.endsWith('.tgz') ||
          f.includes('.depverify-cache'),
      ),
    ).toEqual([]);
    expect(
      fs.readFileSync(path.join(ROOT, 'dist/cli/index.js'), 'utf8').startsWith('#!/usr/bin/env node'),
    ).toBe(true);
  });
  it('the installed bin shim works (as a user would run it)', () => {
    const r = run(`"${bin}"`, ['--version'], { shell: true });
    expect(r.code).toBe(0);
    expect(r.out.trim()).toMatch(/^\d+\.\d+\.\d+/);
  });
  it('installed CLI entry starts: --help and --version', () => {
    const help = dv(['--help']);
    expect(help.code).toBe(0);
    expect(help.out).toContain('verify');
    const v = dv(['--version']);
    expect(v.out.trim()).toBe(JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version);
  });
  it('doctor reports a healthy environment', () => {
    const d = dv(['doctor']);
    expect(d.out).toMatch(/Node\.js: v/);
    expect(d.code, d.out).toBe(0);
  });
});

describe('smoke: live npm registry', () => {
  it('verifies lodash@4.17.21 (live metadata checked first)', async () => {
    const meta = (await (await fetch('https://registry.npmjs.org/lodash/4.17.21')).json()) as {
      name: string;
      version: string;
      dist: { integrity: string };
    };
    expect(meta).toMatchObject({ name: 'lodash', version: '4.17.21' });
    const r = dv(['verify', 'lodash@4.17.21', '--format', 'json']);
    const rep = JSON.parse(r.out);
    expect(r.code).toBe(0);
    const rules = rep.findings.map((f: { rule: string }) => f.rule);
    expect(rules).toEqual(
      expect.arrayContaining(['version.resolved', 'integrity.verified', 'signature.verified', 'vuln.scan']),
    );
    expect(
      rep.findings.find((f: { rule: string }) => f.rule === 'integrity.verified').evidence.join(),
    ).toContain('sha512');
    expect(rep.packages[0]).toMatchObject({ name: 'lodash', version: '4.17.21' });
  });
  it('verifies a scoped package (@types/node@22.0.0)', () => {
    const r = dv(['verify', '@types/node@22.0.0', '--format', 'json']);
    const rep = JSON.parse(r.out);
    expect(rep.packages[0]).toMatchObject({ name: '@types/node', version: '22.0.0' });
    expect(rep.findings.some((f: { rule: string }) => f.rule === 'integrity.verified')).toBe(true);
    expect(r.code).toBe(0);
  });
  it('resolves a range to an actual version and explains it', () => {
    const rep = JSON.parse(dv(['verify', 'ms@^2.0.0', '--format', 'json']).out);
    const f = rep.findings.find((x: { rule: string }) => x.rule === 'version.resolved');
    expect(f.evidence.join('\n')).toMatch(/method: range/);
  });
  it('invalid package: clean BLOCK report, exit 1, no crash', () => {
    const r = dv(['verify', 'nonexistent-package-name-123456@1.0.0']);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/did not return this package/);
    expect(r.out).toMatch(/FINAL RESULT: BLOCKED/);
    expect(r.err).not.toMatch(/at .*\.js:\d+/);
  });
  it('missing version is BLOCKed', () => {
    const r = dv(['verify', 'lodash@999.0.0']);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/not found in the registry/);
  });
  it('import compatibility on a real package: real export passes, hallucinated export fails', () => {
    const f = path.join(work, 'gen.ts');
    fs.writeFileSync(f, 'import { z } from "zod";\nimport { notARealExport } from "zod";\n');
    const rep = JSON.parse(dv(['verify', 'zod@3.23.8', '--code-file', f, '--format', 'json']).out);
    const imp = rep.findings.filter((x: { rule: string }) => x.rule.startsWith('import.'));
    expect(imp.find((x: { rule: string }) => x.rule === 'import.compatible').description).toMatch(/"z"/);
    expect(imp.find((x: { rule: string }) => x.rule === 'import.incompatible').location).toMatchObject({
      line: 2,
    });
  });
});

describe('smoke: project scan and offline mode', () => {
  const sample = path.join(ROOT, 'examples', 'sample-project');
  it('scans the sample project (lockfile v3, transitive graph, source imports)', () => {
    const r = dv(['scan', '--cwd', sample, '--format', 'json']);
    const rep = JSON.parse(r.out);
    expect(rep.command).toBe('scan');
    expect(rep.packages.map((p: { name: string }) => p.name).sort()).toEqual(['ms', 'picocolors', 'zod']);
    expect(rep.stats.lockfileVersion).toBe(3);
    expect(rep.findings.some((f: { rule: string }) => f.rule === 'vuln.scan')).toBe(true);
    expect(rep.findings.some((f: { rule: string }) => f.rule === 'import.compatible')).toBe(true);
    expect([0, 1]).toContain(r.code);
  });
  it('writes SARIF and JSON files', () => {
    const sarif = path.join(work, 'r.sarif');
    dv(['scan', '--cwd', sample, '--format', 'sarif', '--output', sarif]);
    expect(JSON.parse(fs.readFileSync(sarif, 'utf8')).version).toBe('2.1.0');
  });
  it('has NO side effects on the scanned project (hash comparison)', () => {
    const before = hashTree(sample);
    dv(['scan', '--cwd', sample]);
    dv(['scan', '--cwd', sample, '--offline']);
    expect(hashTree(sample)).toEqual(before);
    expect(fs.existsSync(path.join(sample, 'node_modules'))).toBe(false);
  });
  it('--offline with warm cache works from cache and is honest about uncached checks', () => {
    dv(['scan', '--cwd', sample]); // warm the cache
    const warm = JSON.parse(dv(['scan', '--cwd', sample, '--offline', '--format', 'json']).out);
    expect(warm.findings.some((f: { rule: string }) => f.rule === 'vuln.scan')).toBe(true);
    expect(warm.notChecked.join('\n')).toMatch(/Offline mode/);
  });
  it('--offline with an empty cache reports UNKNOWN, never PASS', () => {
    const r = dv(['scan', '--cwd', sample, '--offline', '--format', 'json'], {
      env: { DEPVERIFY_CACHE_DIR: path.join(work, 'empty-cache') },
    });
    const rep = JSON.parse(r.out);
    expect(rep.result).toBe('INCOMPLETE');
    expect(rep.findings.some((f: { status: string }) => f.status === 'PASS')).toBe(false);
    expect(r.code).toBe(0);
  });
  it('exit code 2 for a directory without package.json', () => {
    expect(dv(['scan', '--cwd', work]).code).toBe(2);
  });
});

describe('smoke: alternatives and AI integration (installed package, real network)', () => {
  it('compares the deprecated "request" package with healthier alternatives', () => {
    const r = dv(['verify', 'request@2.88.2', '--format', 'json', '--quiet']);
    const rep = JSON.parse(r.out);
    expect(rep.recommendations).toHaveLength(1);
    const rec = rep.recommendations[0];
    expect(rec.current.profile.deprecated).toBeTruthy();
    expect(rec.current.score.total).toBeLessThanOrEqual(10);
    expect(rec.alternatives.length).toBeGreaterThan(0);
    expect(rec.alternatives[0].profile.name).not.toBe('request');
    expect(rec.verdict).toMatch(/REPLACE|CONSIDER/);
    expect(r.code).toBe(0); // advisory only: does not change the exit code
  });
  it('--alternatives never removes the section', () => {
    const rep = JSON.parse(dv(['verify', 'ms@2.1.3', '--format', 'json', '--alternatives', 'never']).out);
    expect(rep.recommendations).toEqual([]);
  });
  it('guard denies an invented package and allows a real one', () => {
    const bad = dv(['guard', '--command', 'npm install ms@2.1.3 zz-not-a-real-package-84721']);
    expect(bad.code).toBe(2);
    expect(bad.err).toMatch(/zz-not-a-real-package-84721/);
    expect(dv(['guard', '--command', 'npm install ms@2.1.3']).code).toBe(0);
    expect(dv(['guard', '--command', 'ls -la']).code).toBe(0);
  });
  it('guard reads a hook payload from stdin', () => {
    const r = spawnSync(process.execPath, [entry, 'guard'], {
      input: JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'npx -y zz-not-a-real-cli-84721' } }),
      encoding: 'utf8',
      env: { ...process.env, DEPVERIFY_CACHE_DIR: cacheDir },
      timeout: 120_000,
    });
    expect(r.status).toBe(2);
  });
  it('init: dry run writes nothing, --write creates the hook, a second run changes nothing', () => {
    const proj = fs.mkdtempSync(path.join(work, 'init-'));
    expect(dv(['init', '--claude', '--cwd', proj]).out).toMatch(/Dry run/);
    expect(fs.readdirSync(proj)).toEqual([]);
    dv(['init', '--claude', '--write', '--cwd', proj]);
    const settings = JSON.parse(fs.readFileSync(path.join(proj, '.claude', 'settings.json'), 'utf8'));
    expect(JSON.stringify(settings)).toContain('depverify guard');
    expect(dv(['init', '--claude', '--write', '--cwd', proj]).out).not.toMatch(/\[(CREATE|UPDATE)\]/);
  });
});

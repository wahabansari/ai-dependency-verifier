import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { main } from '../../src/cli/main.js';
import { MockNpm } from '../helpers/mock-npm.js';
import { tmpDir } from '../helpers/ctx.js';
import { silentLogger } from '../../src/utils/logger.js';

function npm() {
  return new MockNpm()
    .add('lodash', { versions: { '4.17.21': {} } })
    .add('@sc/p', { versions: { '1.2.0': {} } })
    .add('risky', { versions: { '1.0.0': {} } })
    .addVuln('risky', '1.0.0', { id: 'GHSA-r', severityLabel: 'CRITICAL' });
}

async function run(
  args: string[],
  mock: MockNpm = npm(),
  extra: { env?: NodeJS.ProcessEnv; stdout?: (s: string) => void } = {},
) {
  let out = '';
  let err = '';
  const code = await main(args, {
    overrides: {
      fetchImpl: mock.fetch,
      sleep: async () => {},
      cacheDir: tmpDir(),
      retries: 1,
      log: silentLogger,
    },
    stdout: extra.stdout ?? ((s) => void (out += s)),
    stderr: (s) => void (err += s),
    env: extra.env ?? {},
    isTTY: false,
  });
  return { code, out, err };
}

describe('CLI', () => {
  it('--help and --version exit 0', async () => {
    const h = await run(['--help']);
    expect(h.code).toBe(0);
    expect(h.out).toMatch(/verify/);
    expect(h.out).toMatch(/scan/);
    expect(h.out).toMatch(/doctor/);
    for (const opt of [
      '--cwd',
      '--format',
      '--output',
      '--source',
      '--code-file',
      '--offline',
      '--no-cache',
      '--verbose',
      '--quiet',
      '--timeout',
      '--max-concurrency',
      '--fail-on',
    ])
      expect(h.out).toContain(opt);
    const v = await run(['--version']);
    expect(v.code).toBe(0);
    expect(v.out.trim()).toBe(JSON.parse(fs.readFileSync('package.json', 'utf8')).version);
  });
  it('verify prints a report and exits 0', async () => {
    const r = await run(['verify', 'lodash@4.17.21']);
    expect(r.code).toBe(0);
    expect(r.out).toContain('AI DEPENDENCY VERIFIER');
    expect(r.out).toContain('FINAL RESULT');
  });
  it('verify accepts scoped packages', async () => {
    expect((await run(['verify', '@sc/p@1.2.0'])).code).toBe(0);
  });
  it('exit 1 for blocking findings (missing package, critical vuln)', async () => {
    const a = await run(['verify', 'nonexistent-package-name-123456@1.0.0']);
    expect(a.code).toBe(1);
    expect(a.out).toMatch(/BLOCKED/);
    expect((await run(['verify', 'risky@1.0.0'])).code).toBe(1);
  });
  it('exit 2 for invalid arguments and configuration', async () => {
    expect((await run(['verify'])).code).toBe(2);
    expect((await run(['verify', 'Bad Name With Spaces'])).code).toBe(2);
    expect((await run(['verify', ''])).code).toBe(2);
    expect((await run(['verify', 'lodash', '--format', 'xml'])).code).toBe(2);
    expect((await run(['verify', 'lodash', '--fail-on', 'nope'])).code).toBe(2);
    expect((await run(['verify', 'lodash', '--timeout', '0'])).code).toBe(2);
    expect((await run(['verify', 'lodash', '--max-concurrency', 'x'])).code).toBe(2);
    expect((await run(['bogus'])).code).toBe(2);
    expect((await run(['scan', '--cwd', tmpDir()])).code).toBe(2);
    const badCfg = tmpDir();
    fs.writeFileSync(path.join(badCfg, '.depverifyrc.json'), '{"policy":{"vulnBlockSeverity":"nope"}}');
    const r = await run(['verify', 'lodash', '--cwd', badCfg]);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/Invalid \.depverifyrc\.json/);
  });
  it('exit 3 when the registry is unavailable', async () => {
    const m = npm();
    m.overrides.set('https://registry.npmjs.org/lodash', () => new Response('x', { status: 503 }));
    const r = await run(['verify', 'lodash@4.17.21'], m);
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/INCOMPLETE/);
  });
  it('exit 4 for unexpected internal errors', async () => {
    const r = await run(['verify', 'lodash@4.17.21'], npm(), {
      stdout: () => {
        throw new Error('boom');
      },
    });
    expect(r.code).toBe(4);
    expect(r.err).toMatch(/internal error: boom/);
  });
  it('--fail-on warn exits 1 on warnings', async () => {
    const m = new MockNpm().add('w', { versions: { '1.0.0': { deprecated: 'old' } } });
    expect((await run(['verify', 'w@1.0.0'], m)).code).toBe(0);
    expect((await run(['verify', 'w@1.0.0', '--fail-on', 'warn'], m)).code).toBe(1);
  });
  it('--format json emits parseable JSON only on stdout', async () => {
    const r = await run(['verify', 'lodash@4.17.21', '--format', 'json']);
    const rep = JSON.parse(r.out);
    expect(rep.schemaVersion).toBe('1');
    expect(rep.exitCode).toBe(0);
  });
  it('--format sarif emits SARIF', async () => {
    const r = await run(['verify', 'risky@1.0.0', '--format', 'sarif']);
    expect(JSON.parse(r.out).version).toBe('2.1.0');
    expect(r.code).toBe(1);
  });
  it('--output writes a file; missing directory is a usage error; stdout stays quiet', async () => {
    const dir = tmpDir();
    const ok = await run([
      'verify',
      'lodash@4.17.21',
      '--format',
      'json',
      '--output',
      'report.json',
      '--cwd',
      dir,
    ]);
    expect(ok.code).toBe(0);
    expect(JSON.parse(fs.readFileSync(path.join(dir, 'report.json'), 'utf8')).command).toBe('verify');
    const bad = await run(['verify', 'lodash@4.17.21', '--output', path.join(dir, 'nope', 'r.json')]);
    expect(bad.code).toBe(2);
    expect(bad.err).toMatch(/Output directory does not exist/);
    const isFile = await run([
      'verify',
      'lodash@4.17.21',
      '--output',
      path.join(dir, 'report.json', 'x.json'),
    ]);
    expect(isFile.code).toBe(2);
  });
  it('--output with an invalid (directory) target is a usage error', async () => {
    const dir = tmpDir();
    const r = await run(['verify', 'lodash@4.17.21', '--output', dir]);
    expect(r.code).toBe(2);
  });
  it('--quiet suppresses the "Report written" notice', async () => {
    const dir = tmpDir();
    const r = await run(['verify', 'lodash@4.17.21', '--output', path.join(dir, 'r.txt'), '--quiet']);
    expect(r.out).toBe('');
    expect(fs.existsSync(path.join(dir, 'r.txt'))).toBe(true);
  });
  it('--verbose shows passing findings', async () => {
    const r = await run(['verify', 'lodash@4.17.21', '--verbose']);
    expect(r.out).toContain('[PASS]');
    expect((await run(['verify', 'lodash@4.17.21'])).out).not.toContain('[PASS]');
  });
  it('--offline with an empty cache never touches the network and is INCOMPLETE', async () => {
    const m = npm();
    const r = await run(['verify', 'lodash@4.17.21', '--offline'], m);
    expect(m.calls).toHaveLength(0);
    expect(r.out).toMatch(/INCOMPLETE/);
    expect(r.code).toBe(0);
    expect((await run(['verify', 'lodash@4.17.21', '--offline', '--fail-on', 'unknown'], m)).code).toBe(1);
  });
  it('scan works end-to-end from a project directory', async () => {
    const dir = tmpDir();
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'demo', dependencies: { lodash: '4.17.21' } }),
    );
    fs.writeFileSync(
      path.join(dir, 'package-lock.json'),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { lodash: '4.17.21' } },
          'node_modules/lodash': {
            version: '4.17.21',
            resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
          },
        },
      }),
    );
    const r = await run(['scan', '--cwd', dir, '--format', 'json']);
    const rep = JSON.parse(r.out);
    expect(rep.command).toBe('scan');
    expect(rep.target).toBe('demo');
    expect(r.code).toBe(0);
  });
  it('doctor reports environment and service health', async () => {
    const r = await run(['doctor']);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/Node\.js: v/);
    expect(r.out).toMatch(/npm registry/);
    expect(r.out).toMatch(/OSV\.dev/);
    expect(r.out).toMatch(/Cache/);
    const down = npm();
    down.overrides.set('https://registry.npmjs.org/-/ping', () => new Response('x', { status: 503 }));
    expect((await run(['doctor'], down)).code).toBe(3);
    expect((await run(['doctor', '--offline'])).out).toMatch(/skipped \(--offline\)/);
    const json = JSON.parse((await run(['doctor', '--format', 'json'])).out);
    expect(Array.isArray(json.checks)).toBe(true);
  });
  it('honours NO_COLOR / non-TTY (no escape codes)', async () => {
    expect((await run(['verify', 'risky@1.0.0'])).out).not.toMatch(/\u001b\[/);
  });
});

describe('CLI: guard, init, alternatives', () => {
  const stdin = (payload: object) => async () => JSON.stringify(payload);

  async function guard(command: string, mock: MockNpm = npm()) {
    let out = '';
    let err = '';
    const code = await main(['guard', '--command', command], {
      overrides: {
        fetchImpl: mock.fetch,
        sleep: async () => {},
        cacheDir: tmpDir(),
        retries: 1,
        log: silentLogger,
      },
      stdout: (s) => void (out += s),
      stderr: (s) => void (err += s),
      env: {},
      isTTY: false,
    });
    return { code, out, err };
  }

  it('guard denies (exit 2) an install of a package that does not exist', async () => {
    const r = await guard('npm install lodash@4.17.21 does-not-exist-xyz');
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/does-not-exist-xyz/);
    expect(r.err).toMatch(/Do not install/);
  });

  it('guard denies a package with a critical advisory when --fail-on is lowered is not needed: critical blocks by default', async () => {
    const r = await guard('npm i risky@1.0.0');
    expect(r.code).toBe(2);
  });

  it('guard allows a verified package silently', async () => {
    const r = await guard('npm install lodash@4.17.21');
    expect(r.code).toBe(0);
    expect(r.err).toBe('');
  });

  it('guard ignores commands that install nothing, without any network call', async () => {
    const mock = npm();
    const r = await guard('npm test && ls', mock);
    expect(r.code).toBe(0);
    expect(mock.calls).toHaveLength(0);
  });

  it('guard reads a hook payload from stdin and skips non-shell tools', async () => {
    const run2 = async (payload: object) => {
      let err = '';
      const mock = npm();
      const code = await main(['guard'], {
        overrides: {
          fetchImpl: mock.fetch,
          sleep: async () => {},
          cacheDir: tmpDir(),
          retries: 1,
          log: silentLogger,
        },
        stdout: () => {},
        stderr: (s) => void (err += s),
        readStdin: stdin(payload),
        env: {},
        isTTY: false,
      });
      return { code, err, calls: mock.calls.length };
    };
    expect((await run2({ tool_name: 'Bash', tool_input: { command: 'npm i nope-nope-123' } })).code).toBe(2);
    const skipped = await run2({ tool_name: 'Edit', tool_input: { file_path: 'x' } });
    expect(skipped).toMatchObject({ code: 0, calls: 0 });
  });

  it('guard fails open (exit 1, never 2) on a broken payload', async () => {
    let err = '';
    const code = await main(['guard'], {
      stdout: () => {},
      stderr: (s) => void (err += s),
      readStdin: async () => 'garbage',
      env: {},
      isTTY: false,
    });
    expect(code).toBe(1);
    expect(err).toMatch(/allowing the command/);
  });

  it('guard fails open when the registry is down', async () => {
    const mock = npm();
    mock.overrides.set('https://registry.npmjs.org/lodash', () => new Response('x', { status: 503 }));
    const r = await guard('npm i lodash', mock);
    expect(r.code).not.toBe(2);
  });

  it('init is a dry run by default and --write creates the files', async () => {
    const cwd = tmpDir();
    const dry = await run(['init', '--claude', '--cwd', cwd]);
    expect(dry.code).toBe(0);
    expect(dry.out).toMatch(/Dry run/);
    expect(fs.readdirSync(cwd)).toEqual([]);
    const real = await run(['init', '--claude', '--write', '--cwd', cwd]);
    expect(real.out).toMatch(/Applied/);
    expect(fs.existsSync(path.join(cwd, '.claude', 'settings.json'))).toBe(true);
  });

  it('init without a target is a usage error', async () => {
    expect((await run(['init'])).code).toBe(2);
  });

  it('verify reports alternatives without changing the exit code; --alternatives never skips them', async () => {
    const mock = new MockNpm()
      .add('old', {
        versions: {
          '1.0.0': {
            deprecated: 'use new',
            pkg: { keywords: ['widget'] },
            published: '2015-01-01T00:00:00Z',
          },
        },
      })
      .add('new', { versions: { '1.0.0': { pkg: { keywords: ['widget'] } } } });
    mock.searchHits = ['new'];
    const withAlt = await run(['verify', 'old@1.0.0', '--format', 'json'], mock);
    const doc = JSON.parse(withAlt.out);
    expect(doc.recommendations).toHaveLength(1);
    expect(doc.recommendations[0].best).toBe('new');
    const never = await run(['verify', 'old@1.0.0', '--format', 'json', '--alternatives', 'never'], mock);
    expect(JSON.parse(never.out).recommendations).toEqual([]);
    expect(withAlt.code).toBe(never.code);
  });
});

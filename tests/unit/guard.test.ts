import { describe, expect, it } from 'vitest';
import { decideGuard, extractPackages, tokenize } from '../../src/cli/commands/guard.js';
import { commandFromHookInput } from '../../src/cli/commands/guard-run.js';
import type { Report } from '../../src/core/types.js';

describe('extractPackages', () => {
  const specs = (c: string) => extractPackages(c).specs;
  it.each([
    ['npm install lodash', ['lodash']],
    ['npm i -D zod@3.23.8 @scope/pkg@^1', ['zod@3.23.8', '@scope/pkg@^1']],
    ['pnpm add --save-dev vitest', ['vitest']],
    ['yarn add react react-dom', ['react', 'react-dom']],
    ['bun add hono', ['hono']],
    ['npm install --registry https://r.example lodash', ['lodash']],
    ['cd app && npm install express && npm test', ['express']],
    ['NODE_ENV=production npm install -g pkg-a', ['pkg-a']],
    ['npm install foo@npm:lodash@4', ['foo@npm:lodash@4']],
    ['npx -y create-vite@latest my-app --template react', ['create-vite@latest']],
    ['npx --package=@scope/cli@2 cli --flag', ['@scope/cli@2']],
    ['pnpm dlx cowsay hi', ['cowsay']],
    ['npm exec -- rimraf dist', ['rimraf']],
    ['bunx prettier --write .', ['prettier']],
    ['npm install "quoted@1.0.0"', ['quoted@1.0.0']],
  ])('%s', (cmd, expected) => {
    expect(specs(cmd)).toEqual(expected);
  });

  it.each([
    'npm install',
    'npm test',
    'ls -la',
    'yarn install',
    'yarn build',
    'echo "npm install fake" > note.txt && true',
    'git commit -m "npm add things"',
  ])('finds nothing in: %s', (cmd) => {
    // Quoted text inside echo/git is still tokenised conservatively: only real package-manager commands count.
    expect(extractPackages(cmd).specs).toEqual([]);
  });

  it('does not treat git, URL, path or tarball arguments as registry packages', () => {
    const r = extractPackages(
      'npm install github:user/repo user/repo ./local ../up /abs C:\\x\\y https://x.test/p.tgz file:../p git+https://x/y.git ./a.tgz',
    );
    expect(r.specs).toEqual([]);
    expect(r.ignored.length).toBeGreaterThanOrEqual(8);
  });

  it('de-duplicates', () => {
    expect(extractPackages('npm i a a && npm i a').specs).toEqual(['a']);
  });
});

describe('tokenize', () => {
  it('handles quotes', () => {
    expect(tokenize(`npm i "a b" 'c' d`)).toEqual(['npm', 'i', 'a b', 'c', 'd']);
  });
});

describe('commandFromHookInput', () => {
  it('reads Bash commands', () => {
    expect(commandFromHookInput('{"tool_name":"Bash","tool_input":{"command":"npm i x"}}')).toEqual({
      command: 'npm i x',
      skip: false,
    });
  });
  it('skips other tools and missing commands', () => {
    expect(commandFromHookInput('{"tool_name":"Edit","tool_input":{}}').skip).toBe(true);
    expect(commandFromHookInput('{"tool_name":"Bash","tool_input":{}}').skip).toBe(true);
  });
  it('rejects invalid JSON', () => {
    expect(() => commandFromHookInput('not json')).toThrow(/not valid JSON/);
  });
});

function report(over: Partial<Report>): Report {
  return { findings: [], exitCode: 0, ...over } as unknown as Report;
}
const f = (status: string, extra: object = {}) => ({
  status,
  package: 'p',
  version: '1.0.0',
  description: 'something',
  ...extra,
});

describe('decideGuard', () => {
  it('denies when the report failed with exit 1', () => {
    const d = decideGuard(report({ exitCode: 1, findings: [f('BLOCK')] as never }), []);
    expect(d.deny).toBe(true);
    expect(d.message).toMatch(/BLOCKED/);
    expect(d.message).toMatch(/Do not install/);
  });
  it('allows with warnings in the message', () => {
    const d = decideGuard(report({ findings: [f('WARN', { recommendation: 'upgrade' })] as never }), []);
    expect(d.deny).toBe(false);
    expect(d.message).toMatch(/not blocking/);
    expect(d.message).toMatch(/upgrade/);
  });
  it('says nothing when everything passed', () => {
    expect(decideGuard(report({ findings: [f('PASS')] as never }), [])).toEqual({ deny: false, message: '' });
  });
  it('flags incomplete results as not safe', () => {
    const d = decideGuard(
      report({ exitCode: 3, findings: [f('UNKNOWN', { incomplete: true })] as never }),
      [],
    );
    expect(d.deny).toBe(false);
    expect(d.message).toMatch(/INCOMPLETE/);
  });
  it('mentions unverified non-registry arguments', () => {
    const d = decideGuard(report({ exitCode: 1, findings: [f('BLOCK')] as never }), ['github:u/r']);
    expect(d.message).toMatch(/github:u\/r/);
  });
});

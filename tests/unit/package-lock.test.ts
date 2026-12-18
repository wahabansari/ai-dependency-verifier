import { describe, expect, it } from 'vitest';
import { parsePackageLock } from '../../src/parser/package-lock.js';

const v3 = {
  lockfileVersion: 3,
  packages: {
    '': {
      name: 'root',
      dependencies: { a: '^1.0.0', alias: 'npm:real@^2.0.0' },
      devDependencies: { dev: '1.0.0' },
    },
    'node_modules/a': {
      version: '1.2.0',
      resolved: 'https://registry.npmjs.org/a/-/a-1.2.0.tgz',
      integrity: 'sha512-AAAA',
    },
    'node_modules/a/node_modules/dup': {
      version: '0.1.0',
      resolved: 'https://registry.npmjs.org/dup/-/dup-0.1.0.tgz',
    },
    'node_modules/dup': { version: '0.2.0', resolved: 'https://registry.npmjs.org/dup/-/dup-0.2.0.tgz' },
    'node_modules/@s/scoped': {
      version: '3.0.0',
      resolved: 'https://registry.npmjs.org/@s/scoped/-/scoped-3.0.0.tgz',
      optional: true,
    },
    'node_modules/alias': {
      name: 'real',
      version: '2.1.0',
      resolved: 'https://registry.npmjs.org/real/-/real-2.1.0.tgz',
    },
    'node_modules/dev': {
      version: '1.0.0',
      dev: true,
      resolved: 'https://registry.npmjs.org/dev/-/dev-1.0.0.tgz',
    },
    'node_modules/peerish': {
      version: '1.0.0',
      peer: true,
      resolved: 'https://registry.npmjs.org/peerish/-/peerish-1.0.0.tgz',
    },
    'node_modules/gitdep': { version: '1.0.0', resolved: 'git+ssh://git@github.com/u/r.git#abc' },
    'node_modules/linked': { resolved: 'packages/linked', link: true },
    'packages/linked': { name: 'linked', version: '1.0.0' },
    'node_modules/filedep': { version: '1.0.0', resolved: 'file:../x' },
  },
};

describe('parsePackageLock', () => {
  it('parses lockfile v3 including nesting, scopes, aliases and flags', () => {
    const lock = parsePackageLock(v3);
    const by = (p: string) => lock.entries.find((e) => e.path === p)!;
    expect(lock.lockfileVersion).toBe(3);
    expect(by('node_modules/a').integrity).toBe('sha512-AAAA');
    expect(by('node_modules/a/node_modules/dup')).toMatchObject({ name: 'dup', version: '0.1.0' });
    expect(by('node_modules/dup')).toMatchObject({ name: 'dup', version: '0.2.0' });
    expect(by('node_modules/@s/scoped')).toMatchObject({
      name: '@s/scoped',
      optional: true,
      kind: 'registry',
    });
    expect(by('node_modules/alias')).toMatchObject({ name: 'real', aliasOf: 'alias', version: '2.1.0' });
    expect(by('node_modules/dev').dev).toBe(true);
    expect(by('node_modules/peerish').peer).toBe(true);
    expect(by('node_modules/gitdep').kind).toBe('git');
    expect(by('node_modules/linked').kind).toBe('link');
    expect(by('packages/linked').kind).toBe('link');
    expect(by('node_modules/filedep').kind).toBe('file');
    expect(lock.rootDeclared).toMatchObject({ a: '^1.0.0', dev: '1.0.0' });
  });
  it('parses lockfile v2 (packages map) like v3', () => {
    expect(parsePackageLock({ ...v3, lockfileVersion: 2, dependencies: {} }).entries.length).toBe(
      parsePackageLock(v3).entries.length,
    );
  });
  it('parses lockfile v1 with nested dependencies, aliases and git sources', () => {
    const lock = parsePackageLock({
      lockfileVersion: 1,
      dependencies: {
        a: {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz',
          integrity: 'sha1-x',
          dependencies: {
            b: { version: '2.0.0', resolved: 'https://registry.npmjs.org/b/-/b-2.0.0.tgz', dev: true },
          },
        },
        al: { version: 'npm:real@3.0.0', resolved: 'https://registry.npmjs.org/real/-/real-3.0.0.tgz' },
        g: { version: 'github:u/r#abc' },
      },
    });
    expect(lock.entries.map((e) => `${e.name}@${e.version}`)).toEqual([
      'a@1.0.0',
      'b@2.0.0',
      'real@3.0.0',
      'g@github:u/r#abc',
    ]);
    expect(lock.entries[1]).toMatchObject({ dev: true, path: 'a>b' });
    expect(lock.entries[2]).toMatchObject({ aliasOf: 'al' });
    expect(lock.entries[3]!.kind).toBe('git');
  });
  it('rejects unsupported future lockfile versions', () => {
    expect(() => parsePackageLock({ lockfileVersion: 4, packages: {} })).toThrow(
      /Unsupported lockfileVersion 4/,
    );
    expect(() => parsePackageLock({ lockfileVersion: 0 })).toThrow(/Unsupported/);
  });
  it('rejects malformed lockfiles', () => {
    expect(() => parsePackageLock(null)).toThrow(/JSON object/);
    expect(() => parsePackageLock([])).toThrow(/JSON object/);
    expect(() => parsePackageLock({})).toThrow(/lockfileVersion/);
    expect(() => parsePackageLock({ lockfileVersion: 3 })).toThrow(/packages/);
  });
  it('tolerates entries without resolved metadata', () => {
    const lock = parsePackageLock({
      lockfileVersion: 3,
      packages: { 'node_modules/x': { version: '1.0.0' } },
    });
    expect(lock.entries[0]).toMatchObject({ name: 'x', version: '1.0.0', kind: 'registry' });
    expect(lock.entries[0]!.resolved).toBeUndefined();
  });
});

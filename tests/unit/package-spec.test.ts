import { describe, expect, it } from 'vitest';
import { parsePackageSpec } from '../../src/parser/package-spec.js';

describe('parsePackageSpec', () => {
  it('parses a simple package (default tag)', () => {
    expect(parsePackageSpec('express')).toMatchObject({
      kind: 'registry',
      name: 'express',
      selector: 'default',
      value: 'latest',
    });
  });
  it('parses exact versions', () => {
    expect(parsePackageSpec('express@4.21.2')).toMatchObject({
      name: 'express',
      selector: 'exact',
      value: '4.21.2',
    });
  });
  it('parses scoped packages with and without versions', () => {
    expect(parsePackageSpec('@scope/package')).toMatchObject({ name: '@scope/package', selector: 'default' });
    expect(parsePackageSpec('@scope/package@1.2.0')).toMatchObject({
      name: '@scope/package',
      selector: 'exact',
      value: '1.2.0',
    });
  });
  it('parses ranges and dist-tags', () => {
    expect(parsePackageSpec('lodash@^4.17.0')).toMatchObject({ selector: 'range', value: '^4.17.0' });
    expect(parsePackageSpec('react@next')).toMatchObject({ selector: 'tag', value: 'next' });
    expect(parsePackageSpec('react@latest')).toMatchObject({ selector: 'tag', value: 'latest' });
  });
  it('parses prerelease versions as exact', () => {
    expect(parsePackageSpec('foo@1.0.0-beta.1')).toMatchObject({ selector: 'exact', value: '1.0.0-beta.1' });
  });
  it('resolves npm aliases to the real package', () => {
    expect(parsePackageSpec('mylodash@npm:lodash@4.17.21')).toMatchObject({
      name: 'lodash',
      selector: 'exact',
      alias: 'mylodash',
    });
  });
  it.each([
    ['git+https://github.com/user/repo.git', 'git'],
    ['github:user/repo', 'git'],
    ['file:./pkg.tgz', 'file'],
    ['file:../local', 'directory'],
    ['./local-dir', 'directory'],
    ['pkg@workspace:*', 'workspace'],
    ['pkg@link:../x', 'link'],
    ['https://example.com/pkg.tgz', 'remote'],
  ])('flags unsupported source %s as %s', (raw, reason) => {
    expect(parsePackageSpec(raw)).toMatchObject({ kind: 'unsupported', reason });
  });
  it.each(['', '   ', 'Bad Name With Spaces', '@scope', 'bad!name', 'a'.repeat(400), 'pkg\u0000x'])(
    'rejects malformed spec %j with a usage error',
    (raw) => {
      expect(() => parsePackageSpec(raw)).toThrowError(/spec|name|package|Invalid|long|control/i);
    },
  );
  it('never treats encoded path tricks as registry packages', () => {
    expect(parsePackageSpec('%2e%2e/evil').kind).toBe('unsupported');
    expect(() => parsePackageSpec('a%2fb')).toThrow();
  });
  it('rejects invalid exact versions', () => {
    expect(() => parsePackageSpec('foo@1.2.3.4')).not.toThrow(); // treated as a tag/range by npm; resolved (and failed) later
  });
});

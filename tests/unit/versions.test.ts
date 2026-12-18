import { describe, expect, it } from 'vitest';
import { resolveVersion } from '../../src/registry/versions.js';
import type { Packument } from '../../src/registry/metadata.js';

const pack = (versions: Record<string, { deprecated?: string }>, tags: Record<string, string>): Packument =>
  ({
    name: 'p',
    'dist-tags': tags,
    versions: Object.fromEntries(Object.entries(versions).map(([v, x]) => [v, { version: v, ...x }])),
  }) as Packument;

const p = pack(
  { '1.0.0': {}, '1.1.0': {}, '1.2.0': { deprecated: 'old' }, '2.0.0-beta.1': {}, '2.0.0': {} },
  { latest: '2.0.0', next: '2.0.0-beta.1' },
);

describe('resolveVersion', () => {
  it('resolves exact existing versions', () => {
    expect(resolveVersion(p, { selector: 'exact', value: '1.1.0' })).toMatchObject({
      ok: true,
      version: '1.1.0',
      method: 'exact',
    });
  });
  it('reports a missing exact version with nearby suggestions', () => {
    const r = resolveVersion(p, { selector: 'exact', value: '9.9.9' });
    expect(r).toMatchObject({ ok: false, reason: 'missing-version' });
    expect(!r.ok && r.message).toContain('2.0.0');
  });
  it('rejects an invalid semantic version', () => {
    expect(resolveVersion(p, { selector: 'exact', value: 'banana' })).toMatchObject({
      ok: false,
      reason: 'invalid',
    });
  });
  it('resolves ranges to the highest match and says how', () => {
    expect(resolveVersion(p, { selector: 'range', value: '^1.0.0' })).toMatchObject({
      ok: true,
      version: '1.1.0',
      method: 'range',
    });
  });
  it('prefers non-deprecated versions within a range', () => {
    const r = resolveVersion(p, { selector: 'range', value: '~1.2.0' });
    expect(r).toMatchObject({ ok: true, version: '1.2.0' }); // only match, deprecated fallback
  });
  it('reports ranges with no match', () => {
    expect(resolveVersion(p, { selector: 'range', value: '>=5' })).toMatchObject({
      ok: false,
      reason: 'no-match',
    });
  });
  it('does not select prereleases for plain ranges', () => {
    expect(resolveVersion(p, { selector: 'range', value: '>=2.0.0-alpha <3' })).toMatchObject({
      ok: true,
      version: '2.0.0',
    });
  });
  it('resolves latest by default and custom dist-tags', () => {
    expect(resolveVersion(p, { selector: 'default', value: 'latest' })).toMatchObject({
      ok: true,
      version: '2.0.0',
      method: 'default-latest',
    });
    expect(resolveVersion(p, { selector: 'tag', value: 'next' })).toMatchObject({
      ok: true,
      version: '2.0.0-beta.1',
      method: 'dist-tag',
    });
  });
  it('fails for unknown dist-tags and is deterministic', () => {
    expect(resolveVersion(p, { selector: 'tag', value: 'nope' })).toMatchObject({
      ok: false,
      reason: 'unknown-tag',
    });
    const a = resolveVersion(p, { selector: 'range', value: '^1' });
    const b = resolveVersion(p, { selector: 'range', value: '^1' });
    expect(a).toEqual(b);
  });
});

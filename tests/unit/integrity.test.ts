import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { digestsEqual, parseSri, sriFromShasum } from '../../src/inspector/integrity.js';

const data = Buffer.from('hello');
const sha512 = createHash('sha512').update(data).digest('base64');
const sha256 = createHash('sha256').update(data).digest('base64');
const sha1hex = createHash('sha1').update(data).digest('hex');

describe('SRI parsing', () => {
  it('parses sha512 and prefers the strongest algorithm', () => {
    const r = parseSri(`sha256-${sha256} sha512-${sha512}`)!;
    expect(r[0]!.algo).toBe('sha512');
    expect(digestsEqual(r[0]!.digest, createHash('sha512').update(data).digest())).toBe(true);
  });
  it('rejects malformed, unknown or wrong-length values', () => {
    expect(parseSri('sha512-AAAA')).toBeUndefined();
    expect(parseSri('md5-AAAA')).toBeUndefined();
    expect(parseSri('garbage')).toBeUndefined();
    expect(parseSri(undefined)).toBeUndefined();
    expect(parseSri('')).toBeUndefined();
  });
  it('converts legacy shasum values', () => {
    expect(sriFromShasum(sha1hex)![0]!.algo).toBe('sha1');
    expect(sriFromShasum('xyz')).toBeUndefined();
  });
  it('compares digests', () => {
    expect(digestsEqual(Buffer.from('a'), Buffer.from('b'))).toBe(false);
    expect(digestsEqual(Buffer.from('a'), Buffer.from('aa'))).toBe(false);
  });
});

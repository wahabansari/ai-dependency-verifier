import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { ArchiveError } from '../../src/core/errors.js';
import { parseSri } from '../../src/inspector/integrity.js';
import {
  classifyPath,
  downloadAndInspect,
  validateTarballUrl,
  DEFAULT_TARBALL_LIMITS,
} from '../../src/registry/tarball.js';
import { HttpClient } from '../../src/utils/http.js';
import { FileCache } from '../../src/cache/cache.js';
import { silentLogger } from '../../src/utils/logger.js';
import { buildTar, buildTgz, packageTgz, sriOf } from '../helpers/tar-builder.js';
import { tmpDir } from '../helpers/ctx.js';

const HOST = 'registry.npmjs.org';
const URL_OK = `https://${HOST}/p/-/p-1.0.0.tgz`;

function client(body: Buffer | (() => Response), headers: Record<string, string> = {}): HttpClient {
  const fetchImpl: typeof fetch = async () =>
    typeof body === 'function' ? body() : new Response(body, { status: 200, headers });
  return new HttpClient({
    timeoutMs: 5000,
    retries: 0,
    offline: false,
    cache: new FileCache({ dir: tmpDir(), disabled: true }),
    logger: silentLogger,
    userAgent: 't',
    fetchImpl,
    sleep: async () => {},
  });
}
const run = (tgz: Buffer, sri?: string, limits = DEFAULT_TARBALL_LIMITS) =>
  downloadAndInspect(client(tgz), URL_OK, sri ? parseSri(sri) : undefined, HOST, limits);

describe('classifyPath', () => {
  it.each([
    ['package/../../etc/passwd', 'path-traversal'],
    ['package/a/../../../x', 'path-traversal'],
    ['/etc/passwd', 'absolute-path'],
    ['C:\\Windows\\x', 'absolute-path'],
    ['package\\..\\x', 'path-traversal'],
  ])('rejects %s', (p, kind) => {
    expect(classifyPath(p)).toMatchObject({ ok: false, issue: { kind } });
  });
  it('strips the first component like npm does', () => {
    expect(classifyPath('package/lib/index.js')).toEqual({ ok: true, path: 'lib/index.js' });
    expect(classifyPath('weird-top/package.json')).toEqual({ ok: true, path: 'package.json' });
  });
});

describe('validateTarballUrl (SSRF guard)', () => {
  it('accepts the registry host over https', () => {
    expect(validateTarballUrl(URL_OK, HOST).host).toBe(HOST);
  });
  it.each([
    ['http://registry.npmjs.org/x.tgz', /HTTPS/],
    ['https://evil.example.com/x.tgz', /not the registry host/],
    ['https://user:pw@registry.npmjs.org/x.tgz', /credentials/],
    ['https://registry.npmjs.org.evil.com/x.tgz', /not the registry host/],
    ['https://169.254.169.254/latest', /not the registry host/],
    ['not a url', /valid URL/],
  ])('rejects %s', (url, msg) => {
    expect(() => validateTarballUrl(url, HOST)).toThrowError(msg);
  });
});

describe('downloadAndInspect', () => {
  const files = {
    'package.json': '{"name":"p","version":"1.0.0"}',
    'index.js': 'module.exports = {a:1}',
    'types.d.ts': 'export const a: number;',
  };

  it('inspects a normal tarball and verifies integrity', async () => {
    const tgz = packageTgz(files);
    const r = await run(tgz, sriOf(tgz));
    expect(r.integrity.ok).toBe(true);
    expect(r.fileList.sort()).toEqual(['index.js', 'package.json', 'types.d.ts']);
    expect(r.files.get('index.js')).toContain('module.exports');
    expect(r.issues).toEqual([]);
  });
  it('reports integrity mismatch and discards contents', async () => {
    const tgz = packageTgz(files);
    const r = await run(tgz, sriOf(Buffer.from('other')));
    expect(r.integrity.ok).toBe(false);
    expect(r.files.size).toBe(0);
  });
  it('supports sha1 (legacy) digests', async () => {
    const tgz = packageTgz(files);
    expect((await run(tgz, sriOf(tgz, 'sha1'))).integrity).toMatchObject({ ok: true, algo: 'sha1' });
  });
  it('reports undefined integrity when none is advertised', async () => {
    expect((await run(packageTgz(files))).integrity.ok).toBeUndefined();
  });
  it('rejects invalid gzip', async () => {
    await expect(run(Buffer.from('this is not gzip at all'))).rejects.toMatchObject({ reason: 'corrupt' });
  });
  it('rejects truncated gzip', async () => {
    const tgz = packageTgz({ ...files, 'big.js': 'x'.repeat(50_000) });
    await expect(run(tgz.subarray(0, Math.floor(tgz.length / 2)))).rejects.toMatchObject({
      reason: 'truncated',
    });
  });
  it('rejects a corrupt tar (bad checksum)', async () => {
    const tar = buildTar([{ path: 'package/a.js', content: 'x' }]);
    tar[10] = 0x7a; // corrupt the header name after checksum computed
    await expect(run(gzipSync(tar))).rejects.toMatchObject({ reason: 'corrupt' });
  });
  it('rejects a tar that ends inside file data', async () => {
    const tar = buildTar([{ path: 'package/a.js', content: 'y'.repeat(2000) }], { terminate: false });
    await expect(run(gzipSync(tar.subarray(0, 700)))).rejects.toMatchObject({ reason: 'truncated' });
  });
  it('records path traversal, absolute paths, symlinks and special files as issues without extracting', async () => {
    const tgz = buildTgz([
      { path: 'package/package.json', content: '{}' },
      { path: 'package/../../evil.js', content: 'boom' },
      { path: '/etc/cron.d/evil', content: 'boom' },
      { path: 'package/link', type: '2', linkname: '../../etc/passwd' },
      { path: 'package/hard', type: '1', linkname: 'package/package.json' },
      { path: 'package/dev', type: '3' },
      { path: 'package/vendor/inner.tgz', content: 'nested' },
    ]);
    const r = await run(tgz);
    const kinds = r.issues.map((i) => i.kind).sort();
    expect(kinds).toEqual([
      'absolute-path',
      'hardlink',
      'nested-archive',
      'path-traversal',
      'special-file',
      'symlink',
    ]);
    expect(r.fileList).not.toContain('../evil.js');
    expect(r.files.has('evil.js')).toBe(false);
  });
  it('enforces the file count limit', async () => {
    const many = Array.from({ length: 30 }, (_, i) => ({ path: `package/f${i}.txt`, content: 'x' }));
    await expect(
      run(buildTgz(many), undefined, { ...DEFAULT_TARBALL_LIMITS, maxFiles: 10 }),
    ).rejects.toMatchObject({ reason: 'too-many-files' });
  });
  it('enforces the per-file size limit even when the header lies', async () => {
    const tgz = buildTgz([{ path: 'package/big.bin', content: 'x'.repeat(5000) }]);
    await expect(
      run(tgz, undefined, { ...DEFAULT_TARBALL_LIMITS, maxFileBytes: 1000 }),
    ).rejects.toMatchObject({ reason: 'too-large' });
  });
  it('enforces the total unpacked size limit (archive bomb)', async () => {
    const tgz = buildTgz(
      Array.from({ length: 20 }, (_, i) => ({ path: `package/z${i}`, content: 'a'.repeat(4000) })),
    );
    await expect(
      run(tgz, undefined, { ...DEFAULT_TARBALL_LIMITS, maxUnpackedBytes: 20_000 }),
    ).rejects.toMatchObject({ reason: 'too-large' });
  });
  it('enforces the compressed size limit while streaming', async () => {
    const tgz = packageTgz({ 'package.json': '{}', 'blob.js': Math.random().toString(36).repeat(5000) });
    await expect(
      run(tgz, undefined, { ...DEFAULT_TARBALL_LIMITS, maxCompressedBytes: 200 }),
    ).rejects.toMatchObject({ reason: 'too-large' });
  });
  it('rejects oversized downloads announced by Content-Length before reading', async () => {
    const c = client(Buffer.from('x'), { 'content-length': '999999999999' });
    await expect(downloadAndInspect(c, URL_OK, undefined, HOST)).rejects.toMatchObject({
      reason: 'too-large',
    });
  });
  it('rejects non-registry hosts and plain http before any request', async () => {
    let called = false;
    const c = new HttpClient({
      timeoutMs: 100,
      retries: 0,
      offline: false,
      cache: new FileCache({ dir: tmpDir(), disabled: true }),
      logger: silentLogger,
      userAgent: 't',
      fetchImpl: async () => ((called = true), new Response('')),
    });
    await expect(downloadAndInspect(c, 'https://evil.example/x.tgz', undefined, HOST)).rejects.toBeInstanceOf(
      ArchiveError,
    );
    await expect(
      downloadAndInspect(c, 'http://registry.npmjs.org/x.tgz', undefined, HOST),
    ).rejects.toMatchObject({ reason: 'protocol' });
    expect(called).toBe(false);
  });
  it('refuses redirects to other hosts', async () => {
    const c = client(
      () => new Response(null, { status: 302, headers: { location: 'https://evil.example/x.tgz' } }),
    );
    await expect(downloadAndInspect(c, URL_OK, undefined, HOST)).rejects.toMatchObject({ reason: 'host' });
  });
  it('handles an interrupted transfer', async () => {
    const stream = new ReadableStream<Uint8Array>({
      start(ctl) {
        ctl.enqueue(
          new Uint8Array(gzipSync(buildTar([{ path: 'package/a', content: 'x' }])).subarray(0, 10)),
        );
        ctl.error(new Error('connection reset'));
      },
    });
    const c = client(() => new Response(stream, { status: 200 }));
    await expect(downloadAndInspect(c, URL_OK, undefined, HOST)).rejects.toBeInstanceOf(ArchiveError);
  });
  it('does not write anything to the working directory', async () => {
    const before = process.cwd();
    await run(buildTgz([{ path: 'package/../../evil.txt', content: 'x' }]));
    const fs = await import('node:fs');
    expect(fs.existsSync('../evil.txt')).toBe(false);
    expect(process.cwd()).toBe(before);
  });
});

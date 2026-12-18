import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { FileCache } from '../../src/cache/cache.js';
import { fileFor } from '../../src/cache/storage.js';
import { HttpError, InvalidResponseError, NetworkError, OfflineMissError } from '../../src/core/errors.js';
import { HttpClient, parseRetryAfter } from '../../src/utils/http.js';
import { defaultCacheDir } from '../../src/utils/paths.js';
import { silentLogger } from '../../src/utils/logger.js';
import { mapLimit } from '../../src/utils/concurrency.js';
import { json } from '../helpers/mock-npm.js';
import { tmpDir } from '../helpers/ctx.js';

function make(
  fetchImpl: typeof fetch,
  extra: { offline?: boolean; retries?: number; disabled?: boolean; dir?: string; now?: () => number } = {},
) {
  const sleeps: number[] = [];
  const cache = new FileCache({
    dir: extra.dir ?? tmpDir(),
    disabled: extra.disabled,
    ...(extra.now ? { now: extra.now } : {}),
  });
  const http = new HttpClient({
    timeoutMs: 1000,
    retries: extra.retries ?? 2,
    offline: extra.offline ?? false,
    cache,
    logger: silentLogger,
    userAgent: 't',
    fetchImpl,
    sleep: async (ms) => void sleeps.push(ms),
  });
  return { http, cache, sleeps };
}

describe('HttpClient retry behaviour', () => {
  it('retries 5xx then succeeds', async () => {
    let n = 0;
    const { http } = make(async () => (++n < 3 ? new Response('x', { status: 503 }) : json({ ok: true })));
    expect((await http.json('https://x.test/a')).data).toEqual({ ok: true });
    expect(n).toBe(3);
  });
  it.each([500, 502, 503, 504, 429])('gives up after retries on HTTP %i with HttpError', async (status) => {
    let n = 0;
    const { http } = make(async () => (n++, new Response('x', { status })));
    await expect(http.json('https://x.test/a')).rejects.toMatchObject({ status, name: 'HttpError' });
    expect(n).toBe(3);
  });
  it('honours Retry-After seconds on 429', async () => {
    let n = 0;
    const { http, sleeps } = make(async () =>
      ++n === 1 ? new Response('', { status: 429, headers: { 'retry-after': '2' } }) : json({}),
    );
    await http.json('https://x.test/a');
    expect(sleeps[0]).toBe(2000);
  });
  it('caps absurd Retry-After values', () => {
    expect(parseRetryAfter('999999')).toBe(30_000);
    expect(parseRetryAfter('abc')).toBeUndefined();
    expect(parseRetryAfter(null)).toBeUndefined();
    expect(parseRetryAfter(new Date(Date.now() + 5000).toUTCString(), Date.now())).toBeLessThanOrEqual(5000);
  });
  it('retries network errors (connection reset) and reports them clearly', async () => {
    let n = 0;
    const { http } = make(async () => {
      n++;
      throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } });
    });
    await expect(http.json('https://x.test/a')).rejects.toBeInstanceOf(NetworkError);
    await expect(http.json('https://x.test/a')).rejects.toThrow(/ECONNRESET/);
    expect(n).toBe(6);
  });
  it('reports DNS failures', async () => {
    const { http } = make(
      async () => {
        throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } });
      },
      { retries: 0 },
    );
    await expect(http.json('https://x.test/a')).rejects.toThrow(/ENOTFOUND/);
  });
  it('reports timeouts', async () => {
    const { http } = make(
      async () => {
        throw Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' });
      },
      { retries: 0 },
    );
    await expect(http.json('https://x.test/a')).rejects.toThrow(/timed out/);
  });
  it('does not retry a plain 404 and can hand it back', async () => {
    let n = 0;
    const { http } = make(async () => (n++, json({ error: 'nf' }, 404)));
    expect(await http.json('https://x.test/a', { acceptStatus: [404] })).toMatchObject({
      status: 404,
      data: null,
    });
    expect(n).toBe(1);
    await expect(http.json('https://x.test/a')).rejects.toBeInstanceOf(HttpError);
  });
  it('rejects empty and invalid JSON bodies', async () => {
    await expect(
      make(async () => new Response('', { status: 200 })).http.json('https://x.test/a'),
    ).rejects.toBeInstanceOf(InvalidResponseError);
    await expect(
      make(async () => new Response('{nope', { status: 200 })).http.json('https://x.test/a'),
    ).rejects.toThrow(/Invalid JSON/);
  });
  it('de-duplicates identical in-flight requests', async () => {
    let n = 0;
    const { http } = make(async () => (n++, json({ v: 1 })));
    await Promise.all([
      http.json('https://x.test/a', { cacheKey: 'k' }),
      http.json('https://x.test/a', { cacheKey: 'k' }),
      http.json('https://x.test/a', { cacheKey: 'k' }),
    ]);
    expect(n).toBe(1);
  });
});

describe('caching and offline mode', () => {
  it('serves a cache hit without touching the network', async () => {
    let n = 0;
    const { http } = make(async () => (n++, json({ v: n })));
    const a = await http.json('https://x.test/a', { cacheKey: 'k', ttlMs: 60_000 });
    const b = await http.json('https://x.test/a', { cacheKey: 'k', ttlMs: 60_000 });
    expect(a.fromCache).toBe(false);
    expect(b).toMatchObject({ fromCache: true, data: { v: 1 } });
    expect(n).toBe(1);
  });
  it('refetches after the TTL expires', async () => {
    let n = 0;
    let t = 1_000_000;
    const { http } = make(async () => (n++, json({ v: n })), { now: () => t });
    await http.json('https://x.test/a', { cacheKey: 'k', ttlMs: 1000 });
    t += 5000;
    const b = await http.json('https://x.test/a', { cacheKey: 'k', ttlMs: 1000 });
    expect(b.fromCache).toBe(false);
    expect(n).toBe(2);
  });
  it('offline: serves stale cache, never calls fetch', async () => {
    const dir = tmpDir();
    let t = 0;
    const warm = make(async () => json({ v: 'warm' }), { dir, now: () => t });
    await warm.http.json('https://x.test/a', { cacheKey: 'k', ttlMs: 10 });
    t = 10_000_000;
    let called = false;
    const off = make(async () => ((called = true), json({})), { dir, offline: true, now: () => t });
    expect(await off.http.json('https://x.test/a', { cacheKey: 'k', ttlMs: 10 })).toMatchObject({
      fromCache: true,
      data: { v: 'warm' },
    });
    expect(called).toBe(false);
  });
  it('offline: cache miss raises OfflineMissError', async () => {
    const { http } = make(async () => json({}), { offline: true });
    await expect(http.json('https://x.test/a', { cacheKey: 'missing' })).rejects.toBeInstanceOf(
      OfflineMissError,
    );
    await expect(http.fetchWithRetry('https://x.test/a')).rejects.toBeInstanceOf(OfflineMissError);
  });
  it('--no-cache neither reads nor writes', async () => {
    const dir = tmpDir();
    let n = 0;
    const { http } = make(async () => (n++, json({ v: n })), { dir, disabled: true });
    await http.json('https://x.test/a', { cacheKey: 'k' });
    await http.json('https://x.test/a', { cacheKey: 'k' });
    expect(n).toBe(2);
    expect(fs.readdirSync(dir)).toEqual([]);
  });
  it('recovers from a corrupted cache file by refetching and repairing it', async () => {
    const dir = tmpDir();
    const cache = new FileCache({ dir });
    await cache.set('k', { v: 1 });
    fs.writeFileSync(fileFor(dir, 'k'), '{corrupt json');
    let n = 0;
    const { http } = make(async () => (n++, json({ v: 2 })), { dir });
    expect((await http.json('https://x.test/a', { cacheKey: 'k' })).data).toEqual({ v: 2 });
    expect(n).toBe(1);
    expect(await new FileCache({ dir }).get('k', 1e9)).toEqual({ v: 2 });
  });
  it('rejects cache records whose key does not match (tampering/collisions)', async () => {
    const dir = tmpDir();
    fs.writeFileSync(fileFor(dir, 'k'), JSON.stringify({ key: 'other', storedAt: Date.now(), data: 1 }));
    expect(await new FileCache({ dir }).get('k', 1e9)).toBeUndefined();
  });
  it('writes atomically (no temp files left) and supports clear/stats', async () => {
    const dir = tmpDir();
    const cache = new FileCache({ dir });
    await Promise.all(Array.from({ length: 10 }, (_, i) => cache.set(`k${i}`, { i })));
    expect(fs.readdirSync(dir).filter((f) => f.endsWith('.tmp'))).toEqual([]);
    expect((await cache.stats()).entries).toBe(10);
    expect(await cache.clear()).toBe(10);
    expect((await cache.stats()).entries).toBe(0);
  });
  it('never fails a run because the cache directory is unusable', async () => {
    const file = path.join(tmpDir(), 'afile');
    fs.writeFileSync(file, 'x');
    const cache = new FileCache({ dir: path.join(file, 'sub') });
    await expect(cache.set('k', 1)).resolves.toBeUndefined();
    expect(await cache.get('k', 1000)).toBeUndefined();
  });
});

describe('platform cache directories', () => {
  it('chooses OS-appropriate locations', () => {
    expect(defaultCacheDir({ LOCALAPPDATA: 'C:\\L' }, 'win32')).toContain('depverify');
    expect(defaultCacheDir({ XDG_CACHE_HOME: '/xdg' }, 'linux').replaceAll('\\', '/')).toBe('/xdg/depverify');
    expect(defaultCacheDir({}, 'darwin').replaceAll('\\', '/')).toContain('Library/Caches/depverify');
    expect(defaultCacheDir({ DEPVERIFY_CACHE_DIR: '/custom' }, 'linux')).toBe('/custom');
  });
});

describe('mapLimit', () => {
  it('bounds concurrency and preserves order', async () => {
    let active = 0;
    let peak = 0;
    const out = await mapLimit([1, 2, 3, 4, 5, 6, 7, 8], 3, async (x) => {
      active++;
      peak = Math.max(peak, active);
      await new Promise((r) => setTimeout(r, 5));
      active--;
      return x * 2;
    });
    expect(out).toEqual([2, 4, 6, 8, 10, 12, 14, 16]);
    expect(peak).toBeLessThanOrEqual(3);
  });
});

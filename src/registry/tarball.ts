import { createHash } from 'node:crypto';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createGunzip } from 'node:zlib';
import { ArchiveError, DepverifyError, HttpError } from '../core/errors.js';
import { digestsEqual, type SriHash } from '../inspector/integrity.js';
import { readTar, type TarEntry } from '../inspector/tar.js';
import type { HttpClient } from '../utils/http.js';

export interface TarballLimits {
  maxCompressedBytes: number;
  maxUnpackedBytes: number;
  maxFiles: number;
  maxFileBytes: number;
  /** Per-file / total caps for the text we keep in memory for analysis. */
  maxKeptFileBytes: number;
  maxKeptTotalBytes: number;
}

export const DEFAULT_TARBALL_LIMITS: TarballLimits = {
  maxCompressedBytes: 60 * 1024 * 1024,
  maxUnpackedBytes: 300 * 1024 * 1024,
  maxFiles: 25_000,
  maxFileBytes: 100 * 1024 * 1024,
  maxKeptFileBytes: 2 * 1024 * 1024,
  maxKeptTotalBytes: 48 * 1024 * 1024,
};

export type ArchiveIssueKind =
  | 'path-traversal'
  | 'absolute-path'
  | 'symlink'
  | 'hardlink'
  | 'special-file'
  | 'nested-archive'
  | 'invalid-path';

export interface ArchiveIssue {
  kind: ArchiveIssueKind;
  path: string;
  detail?: string;
}

export interface TarballInspection {
  /** Package-relative path -> text content, only for files kept for analysis. */
  files: Map<string, string>;
  /** Every file path in the tarball (package-relative). */
  fileList: string[];
  fileCount: number;
  unpackedBytes: number;
  compressedBytes: number;
  issues: ArchiveIssue[];
  integrity: { algo?: string; ok: boolean | undefined };
}

/** Strip the first path component the way npm does ("package/…"), normalising separators. */
export function classifyPath(raw: string): { ok: true; path: string } | { ok: false; issue: ArchiveIssue } {
  if (raw.includes('\0'))
    return { ok: false, issue: { kind: 'invalid-path', path: JSON.stringify(raw).slice(0, 120) } };
  const unified = raw.replace(/\\/g, '/');
  if (unified.startsWith('/') || /^[a-zA-Z]:/.test(unified)) {
    return { ok: false, issue: { kind: 'absolute-path', path: raw.slice(0, 200) } };
  }
  const segs = unified.split('/').filter((s) => s !== '' && s !== '.');
  if (segs.includes('..')) return { ok: false, issue: { kind: 'path-traversal', path: raw.slice(0, 200) } };
  if (segs.length === 0) return { ok: false, issue: { kind: 'invalid-path', path: raw.slice(0, 200) } };
  return { ok: true, path: segs.slice(1).join('/') };
}

export function validateTarballUrl(url: string, allowedHost: string): URL {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new ArchiveError(`Tarball URL is not a valid URL.`, 'protocol');
  }
  if (u.protocol !== 'https:')
    throw new ArchiveError(`Tarball URL must use HTTPS (got ${u.protocol}).`, 'protocol');
  if (u.username || u.password) throw new ArchiveError('Tarball URL must not embed credentials.', 'host');
  if (u.host !== allowedHost) {
    throw new ArchiveError(`Tarball host "${u.host}" is not the registry host "${allowedHost}".`, 'host');
  }
  return u;
}

const NESTED = /\.(tgz|tar|tar\.gz|zip|gz|7z|rar)$/i;
const KEEP_TEXT = /\.(js|cjs|mjs|d\.ts|d\.mts|d\.cts)$/i;

function wantsContent(rel: string, size: number, limits: TarballLimits): boolean {
  if (rel === 'package.json') return size <= limits.maxKeptFileBytes;
  return KEEP_TEXT.test(rel) && size <= limits.maxKeptFileBytes;
}

async function fetchTarballResponse(http: HttpClient, url: string, allowedHost: string): Promise<Response> {
  let current = validateTarballUrl(url, allowedHost).toString();
  for (let hops = 0; hops < 4; hops++) {
    const res = await http.fetchWithRetry(current, {
      redirect: 'manual',
      headers: { accept: 'application/octet-stream' },
    });
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('location');
      void res.body?.cancel().catch(() => {});
      if (!loc) throw new ArchiveError('Tarball redirect without Location header.', 'protocol');
      current = validateTarballUrl(new URL(loc, current).toString(), allowedHost).toString();
      continue;
    }
    if (!res.ok) {
      void res.body?.cancel().catch(() => {});
      throw new HttpError(`HTTP ${res.status} downloading tarball`, res.status, current);
    }
    return res;
  }
  throw new ArchiveError('Too many redirects while downloading tarball.', 'protocol');
}

/** Stream-download, hash and inspect a tarball in memory. Never writes package content to disk. */
export async function downloadAndInspect(
  http: HttpClient,
  url: string,
  expected: SriHash[] | undefined,
  allowedHost: string,
  limits: TarballLimits = DEFAULT_TARBALL_LIMITS,
): Promise<TarballInspection> {
  const res = await fetchTarballResponse(http, url, allowedHost);
  const declared = Number(res.headers.get('content-length') ?? '');
  if (Number.isFinite(declared) && declared > limits.maxCompressedBytes) {
    void res.body?.cancel().catch(() => {});
    throw new ArchiveError(`Tarball is ${declared} bytes (limit ${limits.maxCompressedBytes}).`, 'too-large');
  }
  if (!res.body) throw new ArchiveError('Tarball response has no body.', 'truncated');
  const algo = expected?.[0]?.algo;
  const hash = algo ? createHash(algo) : undefined;
  let compressed = 0;
  let unpacked = 0;

  async function* guardCompressed(src: AsyncIterable<Buffer>): AsyncGenerator<Buffer> {
    for await (const chunk of src) {
      compressed += chunk.length;
      if (compressed > limits.maxCompressedBytes) {
        throw new ArchiveError(`Tarball exceeds ${limits.maxCompressedBytes} compressed bytes.`, 'too-large');
      }
      hash?.update(chunk);
      yield chunk;
    }
  }
  async function* guardUnpacked(src: AsyncIterable<Buffer>): AsyncGenerator<Buffer> {
    for await (const chunk of src) {
      unpacked += chunk.length;
      if (unpacked > limits.maxUnpackedBytes + limits.maxFiles * 1024) {
        throw new ArchiveError(
          `Tarball expands beyond ${limits.maxUnpackedBytes} bytes (archive bomb?).`,
          'too-large',
        );
      }
      yield chunk;
    }
  }

  const files = new Map<string, string>();
  const fileList: string[] = [];
  const issues: ArchiveIssue[] = [];
  let keptTotal = 0;
  let unpackedBytes = 0;
  let fileCount = 0;

  try {
    await pipeline(
      Readable.fromWeb(res.body as unknown as import('node:stream/web').ReadableStream<Uint8Array>),
      guardCompressed,
      createGunzip(),
      guardUnpacked,
      async (src: AsyncIterable<Buffer>) => {
        const result = await readTar(src, {
          limits: {
            maxFiles: limits.maxFiles,
            maxEntryBytes: limits.maxFileBytes,
            maxTotalBytes: limits.maxUnpackedBytes,
          },
          wantContent: (e: TarEntry) => {
            if (e.type !== 'file') return false;
            const c = classifyPath(e.path);
            return (
              c.ok && wantsContent(c.path, e.size, limits) && keptTotal + e.size <= limits.maxKeptTotalBytes
            );
          },
          onEntry: (e, content) => {
            const c = classifyPath(e.path);
            if (!c.ok) {
              issues.push(c.issue);
              return;
            }
            if (e.type === 'symlink' || e.type === 'hardlink' || e.type === 'special') {
              issues.push({
                kind: e.type === 'symlink' ? 'symlink' : e.type === 'hardlink' ? 'hardlink' : 'special-file',
                path: c.path,
                ...(e.linkname ? { detail: `-> ${e.linkname.slice(0, 200)}` } : {}),
              });
              return;
            }
            if (e.type !== 'file') return;
            fileCount++;
            unpackedBytes += e.size;
            fileList.push(c.path);
            if (NESTED.test(c.path)) issues.push({ kind: 'nested-archive', path: c.path });
            if (content) {
              keptTotal += content.length;
              files.set(c.path, content.toString('utf8'));
            }
          },
        });
        void result;
      },
    );
  } catch (err) {
    if (err instanceof DepverifyError) throw err;
    const e = err as NodeJS.ErrnoException;
    if (/unexpected end of file/i.test(e.message))
      throw new ArchiveError('Tarball is truncated (unexpected end of gzip stream).', 'truncated');
    if (
      e.code?.startsWith('Z_') ||
      /incorrect header check|invalid (stored|block|distance|code)/i.test(e.message)
    ) {
      throw new ArchiveError(`Tarball is not a valid gzip archive (${e.message}).`, 'corrupt');
    }
    throw new ArchiveError(`Could not read tarball: ${e.message}`, 'corrupt');
  }

  let ok: boolean | undefined;
  if (hash && expected?.[0]) ok = digestsEqual(hash.digest(), expected[0].digest);
  return {
    files: ok === false ? new Map() : files,
    fileList,
    fileCount,
    unpackedBytes,
    compressedBytes: compressed,
    issues,
    integrity: { ...(algo ? { algo } : {}), ok },
  };
}

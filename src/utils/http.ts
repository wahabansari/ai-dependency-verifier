import {
  DepverifyError,
  HttpError,
  InvalidResponseError,
  NetworkError,
  OfflineMissError,
} from '../core/errors.js';
import type { FileCache } from '../cache/cache.js';
import type { Logger } from './logger.js';

export interface HttpClientOptions {
  timeoutMs: number;
  retries: number;
  offline: boolean;
  cache: FileCache;
  logger: Logger;
  userAgent: string;
  /** Authorization header for a URL (private registries only). */
  authFor?: (url: string) => string | undefined;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  baseDelayMs?: number;
}

export interface JsonRequest {
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: unknown;
  /** Cache key; omit to disable caching for this request. */
  cacheKey?: string;
  ttlMs?: number;
  /** Statuses (besides 2xx) returned to the caller instead of throwing. */
  acceptStatus?: number[];
}

export interface JsonResponse {
  status: number;
  data: unknown;
  fromCache: boolean;
}

const MAX_RETRY_AFTER_MS = 30_000;
const RETRYABLE = new Set([408, 425, 429, 500, 502, 503, 504]);
const defaultSleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

export function parseRetryAfter(value: string | null, nowMs = Date.now()): number | undefined {
  if (!value) return undefined;
  const secs = Number(value);
  if (Number.isFinite(secs) && secs >= 0) return Math.min(secs * 1000, MAX_RETRY_AFTER_MS);
  const date = Date.parse(value);
  if (!Number.isNaN(date)) return Math.min(Math.max(date - nowMs, 0), MAX_RETRY_AFTER_MS);
  return undefined;
}

function describeNetworkError(err: unknown): string {
  const e = err as {
    name?: string;
    code?: string;
    cause?: { code?: string; message?: string };
    message?: string;
  };
  if (e?.name === 'TimeoutError' || e?.name === 'AbortError') return 'request timed out';
  return e?.cause?.code ?? e?.code ?? e?.cause?.message ?? e?.message ?? 'unknown network error';
}

export class HttpClient {
  private readonly inflight = new Map<string, Promise<JsonResponse>>();
  private readonly doFetch: typeof fetch;
  private readonly sleep: (ms: number) => Promise<void>;
  requestCount = 0;

  constructor(private readonly opts: HttpClientOptions) {
    this.doFetch = opts.fetchImpl ?? fetch;
    this.sleep = opts.sleep ?? defaultSleep;
  }

  get offline(): boolean {
    return this.opts.offline;
  }

  get timeoutMs(): number {
    return this.opts.timeoutMs;
  }

  get userAgent(): string {
    return this.opts.userAgent;
  }

  get fetchImpl(): typeof fetch {
    return this.doFetch;
  }

  /** Fetch with timeout + retry/backoff/Retry-After. Throws HttpError/NetworkError. */
  async fetchWithRetry(url: string, init: RequestInit = {}): Promise<Response> {
    if (this.opts.offline) throw new OfflineMissError(url);
    const base = this.opts.baseDelayMs ?? 300;
    let lastErr: unknown;
    for (let attempt = 0; attempt <= this.opts.retries; attempt++) {
      let delay = base * 2 ** attempt + Math.floor(Math.random() * base);
      try {
        this.requestCount++;
        const authorization = this.opts.authFor?.(url);
        const res = await this.doFetch(url, {
          ...init,
          redirect: init.redirect ?? 'follow',
          headers: {
            'user-agent': this.opts.userAgent,
            ...(authorization ? { authorization } : {}),
            ...(init.headers as Record<string, string>),
          },
          signal: AbortSignal.timeout(this.opts.timeoutMs),
        });
        if (RETRYABLE.has(res.status) && attempt < this.opts.retries) {
          delay = parseRetryAfter(res.headers.get('retry-after')) ?? delay;
          void res.body?.cancel().catch(() => {});
          this.opts.logger.debug(`HTTP ${res.status} from ${url}; retrying in ${delay}ms`);
          await this.sleep(delay);
          continue;
        }
        if (RETRYABLE.has(res.status)) {
          throw new HttpError(
            `HTTP ${res.status} from ${new URL(url).host} after ${attempt + 1} attempt(s)`,
            res.status,
            url,
            parseRetryAfter(res.headers.get('retry-after')),
          );
        }
        return res;
      } catch (err) {
        if (err instanceof DepverifyError) throw err;
        lastErr = err;
        if (attempt < this.opts.retries) {
          this.opts.logger.debug(`network error (${describeNetworkError(err)}) for ${url}; retrying`);
          await this.sleep(delay);
          continue;
        }
      }
    }
    throw new NetworkError(
      `Network error contacting ${new URL(url).host}: ${describeNetworkError(lastErr)}`,
      lastErr,
    );
  }

  /** Cache a value derived from a (possibly large) response; honours offline/no-cache like json(). */
  async derived<T>(key: string, ttlMs: number, produce: () => Promise<T>): Promise<T> {
    const hit = await this.opts.cache.get<T>(key, ttlMs, this.opts.offline);
    if (hit !== undefined) return hit;
    if (this.opts.offline) throw new OfflineMissError(key);
    const value = await produce();
    await this.opts.cache.set(key, value);
    return value;
  }

  /** JSON request with cache, offline handling, in-flight de-duplication. */
  json(url: string, req: JsonRequest = {}): Promise<JsonResponse> {
    const dedupeKey =
      req.cacheKey ?? `${req.method ?? 'GET'} ${url} ${req.body ? JSON.stringify(req.body) : ''}`;
    const existing = this.inflight.get(dedupeKey);
    if (existing) return existing;
    const p = this.jsonUncached(url, req).finally(() => this.inflight.delete(dedupeKey));
    this.inflight.set(dedupeKey, p);
    return p;
  }

  private async jsonUncached(url: string, req: JsonRequest): Promise<JsonResponse> {
    const { cache } = this.opts;
    if (req.cacheKey) {
      const hit = await cache.get<unknown>(req.cacheKey, req.ttlMs ?? 3_600_000, this.opts.offline);
      if (hit !== undefined) return { status: 200, data: hit, fromCache: true };
      if (this.opts.offline) throw new OfflineMissError(req.cacheKey);
    }
    const res = await this.fetchWithRetry(url, {
      method: req.method ?? 'GET',
      headers: {
        accept: 'application/json',
        ...(req.body !== undefined ? { 'content-type': 'application/json' } : {}),
        ...req.headers,
      },
      ...(req.body !== undefined ? { body: JSON.stringify(req.body) } : {}),
    });
    const accepted = res.ok || (req.acceptStatus ?? []).includes(res.status);
    if (!accepted) {
      void res.body?.cancel().catch(() => {});
      throw new HttpError(`HTTP ${res.status} from ${new URL(url).host}`, res.status, url);
    }
    if (!res.ok) {
      void res.body?.cancel().catch(() => {});
      return { status: res.status, data: null, fromCache: false };
    }
    let text: string;
    try {
      text = await res.text();
    } catch (err) {
      throw new NetworkError(`Connection interrupted while reading response from ${new URL(url).host}`, err);
    }
    if (text.trim() === '') throw new InvalidResponseError(`Empty response body from ${new URL(url).host}`);
    let data: unknown;
    try {
      data = JSON.parse(text);
    } catch (err) {
      throw new InvalidResponseError(`Invalid JSON in response from ${new URL(url).host}`, err);
    }
    if (req.cacheKey) await cache.set(req.cacheKey, data);
    return { status: res.status, data, fromCache: false };
  }
}

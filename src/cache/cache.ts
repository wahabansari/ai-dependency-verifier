import { clearDir, readRecord, statDir, writeRecord } from './storage.js';

export interface CacheOptions {
  dir: string;
  /** --no-cache: never read or write. */
  disabled?: boolean;
  now?: () => number;
}

export class FileCache {
  private readonly now: () => number;
  constructor(private readonly opts: CacheOptions) {
    this.now = opts.now ?? Date.now;
  }

  get dir(): string {
    return this.opts.dir;
  }

  get disabled(): boolean {
    return this.opts.disabled === true;
  }

  /** Fresh entry within ttl, or (allowStale) any entry. Never throws. */
  async get<T>(key: string, ttlMs: number, allowStale = false): Promise<T | undefined> {
    if (this.disabled) return undefined;
    try {
      const rec = await readRecord(this.opts.dir, key);
      if (!rec) return undefined;
      if (!allowStale && this.now() - rec.storedAt > ttlMs) return undefined;
      return rec.data as T;
    } catch {
      return undefined;
    }
  }

  /** Best-effort: a failing cache must never fail a verification. */
  async set(key: string, data: unknown): Promise<void> {
    if (this.disabled) return;
    try {
      await writeRecord(this.opts.dir, key, data, this.now());
    } catch {
      /* ignore */
    }
  }

  clear(): Promise<number> {
    return clearDir(this.opts.dir);
  }

  stats(): Promise<{ entries: number; bytes: number }> {
    return statDir(this.opts.dir);
  }
}

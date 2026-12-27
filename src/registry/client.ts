import { HttpError, InvalidResponseError } from '../core/errors.js';
import type { HttpClient } from '../utils/http.js';
import {
  SearchSchema,
  type Activity,
  type SearchResult,
  PackumentSchema,
  RegistryKeysSchema,
  VersionManifestSchema,
  type Packument,
  type RegistryKeys,
  type VersionManifest,
} from './metadata.js';

export const DEFAULT_REGISTRY = 'https://registry.npmjs.org';

export function encodePackageName(name: string): string {
  // Scoped names: keep "@", encode the slash (registry convention: @scope%2Fname).
  return name.replace('/', '%2F');
}

export class RegistryClient {
  readonly base: string;
  constructor(
    private readonly http: HttpClient,
    private readonly ttlMs: number,
    base: string = DEFAULT_REGISTRY,
    private readonly scopes: ReadonlyMap<string, string> = new Map(),
  ) {
    this.base = base.replace(/\/+$/, '');
  }

  /** Registry that serves this package (scoped registries from .npmrc win). */
  baseFor(name: string): string {
    const scope = name.startsWith('@') ? name.slice(0, name.indexOf('/')) : '';
    return (this.scopes.get(scope) ?? this.base).replace(/\/+$/, '');
  }

  hostFor(name: string): string {
    return new URL(this.baseFor(name)).host;
  }

  /** True when the package does not come from the public npm registry. */
  isPrivate(name: string): boolean {
    return this.baseFor(name) !== DEFAULT_REGISTRY;
  }

  /** Abbreviated packument; null when the registry answers 404. */
  async packument(name: string): Promise<Packument | null> {
    const url = `${this.baseFor(name)}/${encodePackageName(name)}`;
    const res = await this.http.json(url, {
      headers: { accept: 'application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8' },
      cacheKey: `packument:${this.baseFor(name)}:${name}`,
      ttlMs: this.ttlMs,
      acceptStatus: [404],
    });
    if (res.status === 404 || res.data === null) return null;
    const parsed = PackumentSchema.safeParse(res.data);
    if (!parsed.success) {
      throw new InvalidResponseError(
        `Registry returned an unexpected metadata shape for "${name}".`,
        parsed.error,
      );
    }
    return parsed.data;
  }

  /** Full per-version manifest (scripts, exports, repository...); null on 404. */
  async manifest(name: string, version: string): Promise<VersionManifest | null> {
    const url = `${this.baseFor(name)}/${encodePackageName(name)}/${encodeURIComponent(version)}`;
    const res = await this.http.json(url, {
      cacheKey: `manifest:${this.baseFor(name)}:${name}@${version}`,
      ttlMs: this.ttlMs * 24,
      acceptStatus: [404],
    });
    if (res.status === 404 || res.data === null) return null;
    const parsed = VersionManifestSchema.safeParse(res.data);
    if (!parsed.success) {
      throw new InvalidResponseError(
        `Registry returned an unexpected manifest for "${name}@${version}".`,
        parsed.error,
      );
    }
    return parsed.data;
  }

  async keys(base: string = this.base): Promise<RegistryKeys> {
    const res = await this.http.json(`${base}/-/npm/v1/keys`, {
      cacheKey: `keys:${base}`,
      ttlMs: 24 * 3_600_000,
    });
    const parsed = RegistryKeysSchema.safeParse(res.data);
    if (!parsed.success)
      throw new InvalidResponseError('Registry signing keys have an unexpected shape.', parsed.error);
    return parsed.data.keys;
  }

  /** npm registry search (the same data npmjs.com uses). */
  async search(text: string, size = 25): Promise<SearchResult[]> {
    const url = `${this.base}/-/v1/search?text=${encodeURIComponent(text)}&size=${size}`;
    const res = await this.http.json(url, {
      cacheKey: `search:${this.base}:${size}:${text}`,
      ttlMs: this.ttlMs,
    });
    const parsed = SearchSchema.safeParse(res.data);
    if (!parsed.success)
      throw new InvalidResponseError('Registry search returned an unexpected shape.', parsed.error);
    return parsed.data.objects;
  }

  /** Age/maintenance facts from the full packument `time` map (derived + cached; null if the package does not exist). */
  async activity(name: string): Promise<Activity | null> {
    const url = `${this.baseFor(name)}/${encodePackageName(name)}`;
    return this.http.derived<Activity | null>(
      `activity:${this.baseFor(name)}:${name}`,
      this.ttlMs * 6,
      async () => {
        const res = await this.http.fetchWithRetry(url, { headers: { accept: 'application/json' } });
        if (res.status === 404) {
          void res.body?.cancel().catch(() => {});
          return null;
        }
        if (!res.ok) {
          void res.body?.cancel().catch(() => {});
          throw new HttpError(`HTTP ${res.status} from ${new URL(url).host}`, res.status, url);
        }
        let doc: { time?: Record<string, unknown>; 'dist-tags'?: Record<string, string> };
        try {
          doc = JSON.parse(await res.text()) as typeof doc;
        } catch (err) {
          throw new InvalidResponseError(`Invalid JSON in full metadata for "${name}".`, err);
        }
        const time = Object.fromEntries(
          Object.entries(doc.time ?? {}).filter(([, v]) => typeof v === 'string'),
        ) as Record<string, string>;
        const versions = Object.entries(time)
          .filter(([k]) => k !== 'created' && k !== 'modified')
          .sort((a, b) => Date.parse(b[1]) - Date.parse(a[1]));
        const latest = doc['dist-tags']?.latest;
        const yearAgo = Date.now() - 365 * 86_400_000;
        return {
          ...(time.created ? { created: time.created } : {}),
          ...(time.modified ? { modified: time.modified } : {}),
          ...(latest ? { latest } : {}),
          ...(latest && time[latest] ? { latestPublished: time[latest] } : {}),
          versionCount: versions.length,
          releasesLast12Months: versions.filter(([, d]) => Date.parse(d) >= yearAgo).length,
          recent: Object.fromEntries(versions.slice(0, 40)),
        };
      },
    );
  }

  async weeklyDownloads(name: string): Promise<number | undefined> {
    // Never send private package names to the public downloads service.
    if (this.isPrivate(name)) return undefined;
    try {
      const res = await this.http.json(
        `https://api.npmjs.org/downloads/point/last-week/${encodePackageName(name)}`,
        {
          cacheKey: `downloads:${name}`,
          ttlMs: 24 * 3_600_000,
          acceptStatus: [404],
        },
      );
      const d = res.data as { downloads?: unknown } | null;
      return typeof d?.downloads === 'number' ? d.downloads : undefined;
    } catch {
      return undefined;
    }
  }
}

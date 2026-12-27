import { createHash, createSign, generateKeyPairSync } from 'node:crypto';
import { packageTgz, sriOf } from './tar-builder.js';

export interface MockVersion {
  files?: Record<string, string>;
  /** package.json fields merged into the generated manifest. */
  pkg?: Record<string, unknown>;
  deprecated?: string;
  /** Pre-built tarball (overrides `files`). */
  tgz?: Buffer;
  /** Break things for tests */
  integrityOverride?: string;
  noIntegrity?: boolean;
  noSignature?: boolean;
  badSignature?: boolean;
  tarballUrl?: string;
  attestations?: boolean;
  /** ISO publish date used for the packument `time` map. */
  published?: string;
  /** Registry manifest scripts differing from the tarball's. */
  registryScripts?: Record<string, string>;
}

export interface MockPackage {
  versions: Record<string, MockVersion>;
  tags?: Record<string, string>;
}

export interface VulnRecord {
  id: string;
  summary?: string;
  aliases?: string[];
  severityLabel?: string;
  cvss?: string;
  fixed?: string;
  noSeverity?: boolean;
}

const KEYID = 'SHA256:mockkeyid';
const REG = 'https://registry.npmjs.org';

export class MockNpm {
  readonly packages = new Map<string, MockPackage>();
  readonly vulns = new Map<string, VulnRecord[]>();
  readonly calls: { method: string; url: string }[] = [];
  readonly overrides = new Map<string, () => Response>();
  /** Names returned by every registry search. */
  searchHits: string[] = [];
  readonly downloads = new Map<string, number>();
  osvDown?: number;
  osvBadShape = false;
  private readonly keys = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  private readonly tgzCache = new Map<string, { buf: Buffer; integrity: string }>();

  add(name: string, pkg: MockPackage): this {
    this.packages.set(name, pkg);
    return this;
  }

  addVuln(name: string, version: string, rec: VulnRecord): this {
    const key = `${name}@${version}`;
    this.vulns.set(key, [...(this.vulns.get(key) ?? []), rec]);
    return this;
  }

  private tarball(name: string, version: string, v: MockVersion): { buf: Buffer; integrity: string } {
    const key = `${name}@${version}`;
    const cached = this.tgzCache.get(key);
    if (cached) return cached;
    const manifest = { name, version, ...(v.pkg ?? {}) };
    const buf = v.tgz ?? packageTgz({ 'package.json': JSON.stringify(manifest), ...(v.files ?? {}) });
    const out = { buf, integrity: sriOf(buf) };
    this.tgzCache.set(key, out);
    return out;
  }

  private sign(
    name: string,
    version: string,
    integrity: string,
    bad: boolean,
  ): { keyid: string; sig: string } {
    const s = createSign('sha256');
    s.update(`${name}@${version}:${bad ? 'sha512-tampered' : integrity}`);
    return { keyid: KEYID, sig: s.sign(this.keys.privateKey).toString('base64') };
  }

  private manifestOf(name: string, version: string, v: MockVersion): Record<string, unknown> {
    const { buf, integrity } = this.tarball(name, version, v);
    void buf;
    const tarballName = name.includes('/') ? name.split('/')[1] : name;
    const dist: Record<string, unknown> = {
      tarball: v.tarballUrl ?? `${REG}/${name}/-/${tarballName}-${version}.tgz`,
      ...(v.noIntegrity ? {} : { integrity: v.integrityOverride ?? integrity }),
      ...(v.noIntegrity ? {} : { shasum: createHash('sha1').update(buf).digest('hex') }),
      ...(v.noSignature
        ? {}
        : { signatures: [this.sign(name, version, v.integrityOverride ?? integrity, !!v.badSignature)] }),
      ...(v.attestations
        ? {
            attestations: {
              url: `${REG}/-/npm/v1/attestations/${name}@${version}`,
              provenance: { predicateType: 'https://slsa.dev/provenance/v1' },
            },
          }
        : {}),
    };
    return {
      name,
      version,
      description: 'mock package',
      dist,
      ...(v.deprecated ? { deprecated: v.deprecated } : {}),
      ...(v.pkg ?? {}),
      ...(v.registryScripts ? { scripts: v.registryScripts } : {}),
    };
  }

  readonly fetch: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const method = init?.method ?? 'GET';
    this.calls.push({ method, url });
    const ov = this.overrides.get(url);
    if (ov) return ov();
    const u = new URL(url);
    if (u.host === 'api.osv.dev') return this.osv(u, method, init?.body as string | undefined);
    if (u.host === 'api.npmjs.org') {
      const n = decodeURIComponent(u.pathname.split('/last-week/')[1] ?? '');
      return json({ downloads: this.downloads.get(n) ?? 10 });
    }
    if (u.host !== 'registry.npmjs.org') return new Response('nope', { status: 404 });
    const path = decodeURIComponent(u.pathname).slice(1);
    if (path === '-/npm/v1/keys') {
      const der = this.keys.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      return json({
        keys: [
          {
            keyid: KEYID,
            keytype: 'ecdsa-sha2-nistp256',
            scheme: 'ecdsa-sha2-nistp256',
            key: der,
            expires: null,
          },
        ],
      });
    }
    if (path === '-/ping') return json({});
    if (path === '-/v1/search') {
      return json({
        objects: this.searchHits
          .filter((n) => this.packages.has(n))
          .map((n, i) => ({
            package: { name: n, version: '1.0.0', description: `alt ${n}` },
            score: { final: 1 - i / 10 },
          })),
      });
    }
    const tgzMatch = /^(.+)\/-\/.+-(\d[^/]*)\.tgz$/.exec(path);
    if (tgzMatch) {
      const pkg = this.packages.get(tgzMatch[1]!);
      const v = pkg?.versions[tgzMatch[2]!];
      if (!pkg || !v) return new Response('missing', { status: 404 });
      const { buf } = this.tarball(tgzMatch[1]!, tgzMatch[2]!, v);
      return new Response(buf, { status: 200, headers: { 'content-length': String(buf.length) } });
    }
    const segs = path.split('/');
    const scoped = path.startsWith('@');
    const name = scoped ? segs.slice(0, 2).join('/') : segs[0]!;
    const version = scoped ? segs[2] : segs[1];
    const pkg = this.packages.get(name);
    if (!pkg) return json({ error: 'Not found' }, 404);
    if (version) {
      const v = pkg.versions[version];
      return v ? json(this.manifestOf(name, version, v)) : json({ error: 'version not found' }, 404);
    }
    const versions: Record<string, unknown> = {};
    for (const [ver, v] of Object.entries(pkg.versions)) {
      const m = this.manifestOf(name, ver, v) as { dist: unknown; deprecated?: string };
      versions[ver] = {
        name,
        version: ver,
        dist: m.dist,
        ...(m.deprecated ? { deprecated: m.deprecated } : {}),
        hasInstallScript: !!(v.pkg as { scripts?: Record<string, string> } | undefined)?.scripts?.postinstall,
      };
    }
    const latest = pkg.tags?.latest ?? Object.keys(pkg.versions).at(-1)!;
    const time: Record<string, string> = {
      created: '2015-01-01T00:00:00.000Z',
      modified: new Date().toISOString(),
    };
    for (const [ver, v] of Object.entries(pkg.versions))
      time[ver] = v.published ?? '2020-01-01T00:00:00.000Z';
    return json({ name, 'dist-tags': { latest, ...(pkg.tags ?? {}) }, versions, time });
  };

  private osv(u: URL, method: string, body?: string): Response {
    if (this.osvDown) return new Response('down', { status: this.osvDown });
    if (u.pathname === '/v1/querybatch' && method === 'POST') {
      if (this.osvBadShape) return json({ nope: true });
      const q = JSON.parse(body ?? '{}') as { queries: { package: { name: string }; version: string }[] };
      return json({
        results: q.queries.map((x) => ({
          vulns: (this.vulns.get(`${x.package.name}@${x.version}`) ?? []).map((r) => ({
            id: r.id,
            modified: '2025-01-01T00:00:00Z',
          })),
        })),
      });
    }
    const id = decodeURIComponent(u.pathname.replace('/v1/vulns/', ''));
    for (const [key, recs] of this.vulns) {
      const rec = recs.find((r) => r.id === id);
      if (!rec) continue;
      const name = key.slice(0, key.lastIndexOf('@'));
      return json({
        id: rec.id,
        summary: rec.summary ?? `Advisory ${rec.id}`,
        aliases: rec.aliases ?? [],
        modified: '2025-01-01T00:00:00Z',
        ...(rec.noSeverity
          ? {}
          : rec.severityLabel
            ? { database_specific: { severity: rec.severityLabel } }
            : rec.cvss
              ? { severity: [{ type: 'CVSS_V3', score: rec.cvss }] }
              : {}),
        references: [{ type: 'ADVISORY', url: `https://example.test/${rec.id}` }],
        affected: [
          {
            package: { name, ecosystem: 'npm' },
            ranges: [
              { type: 'SEMVER', events: [{ introduced: '0' }, ...(rec.fixed ? [{ fixed: rec.fixed }] : [])] },
            ],
          },
        ],
      });
    }
    return json({ code: 5, message: 'not found' }, 404);
  }
}

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

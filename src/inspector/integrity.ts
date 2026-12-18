import { createHash, timingSafeEqual } from 'node:crypto';

export type SriAlgo = 'sha512' | 'sha384' | 'sha256' | 'sha1';
export interface SriHash {
  algo: SriAlgo;
  digest: Buffer;
}

const STRENGTH: Record<SriAlgo, number> = { sha512: 4, sha384: 3, sha256: 2, sha1: 1 };
const ALGOS = new Set<string>(['sha512', 'sha384', 'sha256', 'sha1']);

/** Parse an SRI string ("sha512-BASE64 sha1-..."). Returns undefined if nothing valid is present. */
export function parseSri(sri: string | undefined): SriHash[] | undefined {
  if (!sri) return undefined;
  const out: SriHash[] = [];
  for (const token of sri.trim().split(/\s+/)) {
    const m = /^([a-z0-9]+)-([A-Za-z0-9+/]+={0,2})(\?.*)?$/.exec(token);
    if (!m || !ALGOS.has(m[1] as string)) continue;
    const digest = Buffer.from(m[2] as string, 'base64');
    const expectedLen = { sha512: 64, sha384: 48, sha256: 32, sha1: 20 }[m[1] as SriAlgo];
    if (digest.length !== expectedLen) continue;
    out.push({ algo: m[1] as SriAlgo, digest });
  }
  return out.length ? out.sort((a, b) => STRENGTH[b.algo] - STRENGTH[a.algo]) : undefined;
}

export function sriFromShasum(shasum: string | undefined): SriHash[] | undefined {
  if (!shasum || !/^[0-9a-f]{40}$/i.test(shasum)) return undefined;
  return [{ algo: 'sha1', digest: Buffer.from(shasum, 'hex') }];
}

export function hashAlgosFor(expected: SriHash[]): SriAlgo[] {
  return [expected[0]!.algo];
}

export function digestsEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

export function sha512Integrity(data: Buffer): string {
  return `sha512-${createHash('sha512').update(data).digest('base64')}`;
}

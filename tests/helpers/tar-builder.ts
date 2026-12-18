import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';

export interface TarSpec {
  path: string;
  content?: string | Buffer;
  /** '0' file, '5' dir, '2' symlink, '1' hardlink, '3' char device */
  type?: string;
  linkname?: string;
  /** Override size field (to craft lies). */
  declaredSize?: number;
}

function octal(value: number, len: number): string {
  return value.toString(8).padStart(len - 1, '0') + '\0';
}

export function header(spec: TarSpec, size: number): Buffer {
  const h = Buffer.alloc(512, 0);
  h.write(spec.path.slice(0, 100), 0, 'utf8');
  h.write('0000644\0', 100);
  h.write('0000000\0', 108);
  h.write('0000000\0', 116);
  h.write(octal(spec.declaredSize ?? size, 12), 124);
  h.write(octal(1_700_000_000, 12), 136);
  h.write('        ', 148);
  h.write(spec.type ?? '0', 156);
  if (spec.linkname) h.write(spec.linkname.slice(0, 100), 157);
  h.write('ustar\0', 257);
  h.write('00', 263);
  let sum = 0;
  for (const b of h) sum += b;
  h.write(octal(sum, 7) + ' ', 148, 'latin1');
  return h;
}

export function tarEntry(spec: TarSpec): Buffer {
  const data = spec.content === undefined ? Buffer.alloc(0) : Buffer.from(spec.content);
  const isFile = (spec.type ?? '0') === '0';
  const body = isFile ? data : Buffer.alloc(0);
  const pad = (512 - (body.length % 512)) % 512;
  return Buffer.concat([header(spec, body.length), body, Buffer.alloc(pad)]);
}

export function buildTar(specs: TarSpec[], opts: { terminate?: boolean } = {}): Buffer {
  const parts = specs.map(tarEntry);
  if (opts.terminate !== false) parts.push(Buffer.alloc(1024));
  return Buffer.concat(parts);
}

export function buildTgz(specs: TarSpec[]): Buffer {
  return gzipSync(buildTar(specs));
}

export function sriOf(buf: Buffer, algo: 'sha512' | 'sha256' | 'sha1' = 'sha512'): string {
  return `${algo}-${createHash(algo).update(buf).digest('base64')}`;
}

/** A normal npm-style tarball: files live under "package/". */
export function packageTgz(files: Record<string, string>, extra: TarSpec[] = []): Buffer {
  return buildTgz([
    ...Object.entries(files).map(([p, c]) => ({ path: `package/${p}`, content: c })),
    ...extra,
  ]);
}

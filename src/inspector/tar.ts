import { ArchiveError } from '../core/errors.js';

export type TarEntryType = 'file' | 'directory' | 'symlink' | 'hardlink' | 'special';

export interface TarEntry {
  /** Path as stored in the archive (after pax / GNU long-name overrides). */
  path: string;
  type: TarEntryType;
  size: number;
  linkname?: string;
}

export interface TarLimits {
  maxFiles: number;
  maxEntryBytes: number;
  maxTotalBytes: number;
}

export interface TarHandlers {
  limits: TarLimits;
  /** Return true to receive the file's bytes in onEntry. Called before the data is read. */
  wantContent(entry: TarEntry): boolean;
  onEntry(entry: TarEntry, content?: Buffer): void;
}

const BLOCK = 512;
const META_MAX = 1024 * 1024;

class ByteReader {
  private chunks: Buffer[] = [];
  private len = 0;
  private done = false;
  private readonly it: AsyncIterator<Buffer>;
  constructor(src: AsyncIterable<Buffer>) {
    this.it = src[Symbol.asyncIterator]();
  }
  private async fill(n: number): Promise<void> {
    while (this.len < n && !this.done) {
      const r = await this.it.next();
      if (r.done) {
        this.done = true;
        break;
      }
      const buf = Buffer.isBuffer(r.value) ? r.value : Buffer.from(r.value as Uint8Array);
      if (buf.length) {
        this.chunks.push(buf);
        this.len += buf.length;
      }
    }
  }
  get buffered(): number {
    return this.len;
  }
  async read(n: number): Promise<Buffer | null> {
    await this.fill(n);
    if (this.len < n) return null;
    const first = this.chunks[0] as Buffer;
    if (first.length >= n) {
      const out = first.subarray(0, n);
      if (first.length === n) this.chunks.shift();
      else this.chunks[0] = first.subarray(n);
      this.len -= n;
      return out;
    }
    const all = Buffer.concat(this.chunks);
    const out = all.subarray(0, n);
    const rest = all.subarray(n);
    this.chunks = rest.length ? [rest] : [];
    this.len = rest.length;
    return out;
  }
  async skip(n: number): Promise<boolean> {
    let left = n;
    while (left > 0) {
      await this.fill(1);
      if (this.len === 0) return false;
      const take = Math.min(left, this.len);
      const first = this.chunks[0] as Buffer;
      if (first.length <= take) this.chunks.shift();
      else this.chunks[0] = first.subarray(take);
      this.len -= take;
      left -= take;
    }
    return true;
  }
  async drain(): Promise<void> {
    while (!this.done) {
      const r = await this.it.next();
      if (r.done) this.done = true;
    }
  }
}

function cstr(buf: Buffer, start: number, len: number): string {
  const slice = buf.subarray(start, start + len);
  const nul = slice.indexOf(0);
  return slice.subarray(0, nul === -1 ? slice.length : nul).toString('utf8');
}

function parseNumber(buf: Buffer, start: number, len: number): number {
  const field = buf.subarray(start, start + len);
  if ((field[0] as number) & 0x80) {
    // base-256 (GNU extension) big-endian, sign bit ignored (sizes are non-negative)
    let v = (field[0] as number) & 0x7f;
    for (let i = 1; i < field.length; i++) v = v * 256 + (field[i] as number);
    if (!Number.isSafeInteger(v))
      throw new ArchiveError('Tar header holds an out-of-range number.', 'corrupt');
    return v;
  }
  const text = cstr(buf, start, len).trim();
  if (text === '') return 0;
  if (!/^[0-7]+$/.test(text)) throw new ArchiveError('Tar header holds a non-octal number.', 'corrupt');
  return parseInt(text, 8);
}

function checksumOk(h: Buffer): boolean {
  const stored = parseNumber(h, 148, 8);
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 32 : (h[i] as number);
  return sum === stored;
}

function parsePax(data: Buffer): Record<string, string> {
  const out: Record<string, string> = {};
  let pos = 0;
  while (pos < data.length) {
    const sp = data.indexOf(0x20, pos);
    if (sp === -1) break;
    const len = parseInt(data.subarray(pos, sp).toString('utf8'), 10);
    if (!Number.isFinite(len) || len <= 0 || pos + len > data.length) break;
    const rec = data.subarray(sp + 1, pos + len - 1).toString('utf8');
    const eq = rec.indexOf('=');
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    pos += len;
  }
  return out;
}

function toType(flag: string): TarEntryType | 'meta-x' | 'meta-g' | 'meta-L' | 'meta-K' {
  switch (flag) {
    case '0':
    case '\0':
    case '7':
      return 'file';
    case '5':
      return 'directory';
    case '2':
      return 'symlink';
    case '1':
      return 'hardlink';
    case 'x':
      return 'meta-x';
    case 'g':
      return 'meta-g';
    case 'L':
      return 'meta-L';
    case 'K':
      return 'meta-K';
    default:
      return 'special';
  }
}

const isZero = (b: Buffer): boolean => {
  for (let i = 0; i < b.length; i++) if (b[i] !== 0) return false;
  return true;
};

/** Streaming, bounded tar reader. Never touches the filesystem. */
export async function readTar(
  src: AsyncIterable<Buffer>,
  handlers: TarHandlers,
): Promise<{ entries: number; totalBytes: number }> {
  const reader = new ByteReader(src);
  const { limits } = handlers;
  let entries = 0;
  let totalBytes = 0;
  let override: { path?: string; linkpath?: string; size?: number } = {};

  while (true) {
    const header = await reader.read(BLOCK);
    if (!header) {
      if (reader.buffered > 0)
        throw new ArchiveError('Tar archive is truncated (partial header).', 'truncated');
      break;
    }
    if (isZero(header)) break;
    if (!checksumOk(header))
      throw new ArchiveError('Tar header checksum mismatch (corrupt archive).', 'corrupt');

    let size = parseNumber(header, 124, 12);
    const kind = toType(String.fromCharCode(header[156] as number));
    const magic = cstr(header, 257, 6);
    let name = cstr(header, 0, 100);
    if (magic.startsWith('ustar')) {
      const prefix = cstr(header, 345, 155);
      if (prefix) name = `${prefix}/${name}`;
    }

    if (kind === 'meta-x' || kind === 'meta-g' || kind === 'meta-L' || kind === 'meta-K') {
      if (size > META_MAX) throw new ArchiveError('Tar metadata record is too large.', 'too-large');
      const data = await reader.read(size);
      if (!data || !(await reader.skip((BLOCK - (size % BLOCK)) % BLOCK))) {
        throw new ArchiveError('Tar archive is truncated (metadata).', 'truncated');
      }
      if (kind === 'meta-x') {
        const pax = parsePax(data);
        if (pax.path) override.path = pax.path;
        if (pax.linkpath) override.linkpath = pax.linkpath;
        if (pax.size && /^\d+$/.test(pax.size)) override.size = Number(pax.size);
      } else if (kind === 'meta-L') {
        override.path = cstr(data, 0, data.length);
      } else if (kind === 'meta-K') {
        override.linkpath = cstr(data, 0, data.length);
      }
      continue;
    }

    if (override.size !== undefined) size = override.size;
    const entry: TarEntry = {
      path: override.path ?? name,
      type: kind,
      size: kind === 'file' ? size : 0,
      ...(kind === 'symlink' || kind === 'hardlink'
        ? { linkname: override.linkpath ?? cstr(header, 157, 100) }
        : {}),
    };
    override = {};

    entries++;
    if (entries > limits.maxFiles) {
      throw new ArchiveError(`Archive holds more than ${limits.maxFiles} entries.`, 'too-many-files');
    }
    const dataSize = kind === 'file' ? size : 0;
    if (dataSize > limits.maxEntryBytes) {
      throw new ArchiveError(
        `Entry "${entry.path.slice(0, 80)}" is ${dataSize} bytes (limit ${limits.maxEntryBytes}).`,
        'too-large',
      );
    }
    totalBytes += dataSize;
    if (totalBytes > limits.maxTotalBytes) {
      throw new ArchiveError(`Archive unpacks to more than ${limits.maxTotalBytes} bytes.`, 'too-large');
    }

    const padded = Math.ceil(dataSize / BLOCK) * BLOCK;
    if (dataSize > 0 && handlers.wantContent(entry)) {
      const content = await reader.read(dataSize);
      if (!content || !(await reader.skip(padded - dataSize))) {
        throw new ArchiveError('Tar archive is truncated (file data).', 'truncated');
      }
      handlers.onEntry(entry, content);
    } else {
      if (padded > 0 && !(await reader.skip(padded))) {
        throw new ArchiveError('Tar archive is truncated (file data).', 'truncated');
      }
      handlers.onEntry(entry);
    }
  }
  await reader.drain();
  return { entries, totalBytes };
}

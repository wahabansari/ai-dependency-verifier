import fs from 'node:fs/promises';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { atomicWrite } from '../utils/filesystem.js';

export interface CacheRecord {
  key: string;
  storedAt: number;
  data: unknown;
}

export function fileFor(dir: string, key: string): string {
  return path.join(dir, `${createHash('sha256').update(key).digest('hex')}.json`);
}

/** Returns undefined for missing OR corrupted records (corrupted ones are deleted). */
export async function readRecord(dir: string, key: string): Promise<CacheRecord | undefined> {
  const file = fileFor(dir, key);
  let raw: string;
  try {
    raw = await fs.readFile(file, 'utf8');
  } catch {
    return undefined;
  }
  try {
    const rec = JSON.parse(raw) as Partial<CacheRecord>;
    if (rec.key !== key || typeof rec.storedAt !== 'number' || !('data' in rec)) throw new Error('shape');
    return rec as CacheRecord;
  } catch {
    await fs.rm(file, { force: true });
    return undefined;
  }
}

export async function writeRecord(dir: string, key: string, data: unknown, now: number): Promise<void> {
  const rec: CacheRecord = { key, storedAt: now, data };
  await atomicWrite(fileFor(dir, key), JSON.stringify(rec));
}

export async function clearDir(dir: string): Promise<number> {
  let count = 0;
  let names: string[] = [];
  try {
    names = await fs.readdir(dir);
  } catch {
    return 0;
  }
  for (const n of names) {
    if (n.endsWith('.json') || n.endsWith('.tmp')) {
      await fs.rm(path.join(dir, n), { force: true });
      count++;
    }
  }
  return count;
}

export async function statDir(dir: string): Promise<{ entries: number; bytes: number }> {
  let entries = 0;
  let bytes = 0;
  try {
    for (const n of await fs.readdir(dir)) {
      if (!n.endsWith('.json')) continue;
      const st = await fs.stat(path.join(dir, n));
      entries++;
      bytes += st.size;
    }
  } catch {
    /* directory does not exist yet */
  }
  return { entries, bytes };
}

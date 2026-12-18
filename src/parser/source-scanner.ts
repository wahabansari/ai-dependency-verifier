import fs from 'node:fs/promises';
import path from 'node:path';
import ts from 'typescript';
import { extractImports, isRelativeOrAbsolute, type ImportRef } from './imports.js';
import { toPosixRelative } from '../utils/paths.js';

const EXTENSIONS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts']);
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next', '.turbo', 'out']);
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 5000;

export interface SourceScanResult {
  imports: ImportRef[];
  filesScanned: number;
  skipped: { file: string; reason: string }[];
}

async function walk(dir: string, out: string[]): Promise<void> {
  if (out.length >= MAX_FILES) return;
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    if (e.isSymbolicLink()) continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name) && !e.name.startsWith('.')) await walk(full, out);
    } else if (
      e.isFile() &&
      EXTENSIONS.has(path.extname(e.name).toLowerCase()) &&
      !e.name.endsWith('.d.ts')
    ) {
      out.push(full);
    }
  }
}

/** Path-alias prefixes from tsconfig.json `compilerOptions.paths` (e.g. "@/*" -> "@/"). */
export function readPathAliases(cwd: string): string[] {
  const cfgPath = ts.findConfigFile(cwd, ts.sys.fileExists, 'tsconfig.json');
  if (!cfgPath) return [];
  const cfg = ts.readConfigFile(cfgPath, ts.sys.readFile);
  const paths = (cfg.config as { compilerOptions?: { paths?: Record<string, unknown> } } | undefined)
    ?.compilerOptions?.paths;
  if (!paths) return [];
  return Object.keys(paths).map((k) => k.replace(/\*$/, ''));
}

export async function scanSource(target: string, cwd: string): Promise<SourceScanResult> {
  const files: string[] = [];
  const st = await fs.stat(target);
  if (st.isDirectory()) await walk(target, files);
  else files.push(target);
  const aliases = readPathAliases(cwd);
  const imports: ImportRef[] = [];
  const skipped: SourceScanResult['skipped'] = [];
  let scanned = 0;
  for (const file of files) {
    const rel = toPosixRelative(file, cwd);
    try {
      const fst = await fs.stat(file);
      if (fst.size > MAX_FILE_BYTES) {
        skipped.push({ file: rel, reason: 'file too large' });
        continue;
      }
      const text = await fs.readFile(file, 'utf8');
      scanned++;
      for (const ref of extractImports(text, rel)) {
        if (ref.specifier !== null) {
          if (isRelativeOrAbsolute(ref.specifier)) continue;
          if (aliases.some((a) => a && ref.specifier!.startsWith(a))) continue;
        }
        imports.push(ref);
      }
    } catch (err) {
      skipped.push({ file: rel, reason: (err as Error).message });
    }
  }
  return { imports, filesScanned: scanned, skipped };
}

import os from 'node:os';
import path from 'node:path';

/** Cross-platform cache directory (override with DEPVERIFY_CACHE_DIR). */
export function defaultCacheDir(env: NodeJS.ProcessEnv = process.env, platform = process.platform): string {
  if (env.DEPVERIFY_CACHE_DIR) return env.DEPVERIFY_CACHE_DIR;
  if (platform === 'win32') {
    return path.join(env.LOCALAPPDATA ?? path.join(os.homedir(), 'AppData', 'Local'), 'depverify', 'cache');
  }
  if (platform === 'darwin') return path.join(os.homedir(), 'Library', 'Caches', 'depverify');
  return path.join(env.XDG_CACHE_HOME ?? path.join(os.homedir(), '.cache'), 'depverify');
}

/** Normalise a path for display/SARIF: forward slashes, relative to base when inside it. */
export function toPosixRelative(file: string, base: string): string {
  const rel = path.relative(base, file);
  const out = rel && !rel.startsWith('..') && !path.isAbsolute(rel) ? rel : file;
  return out.split(path.sep).join('/');
}

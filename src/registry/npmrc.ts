import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

export interface NpmrcConfig {
  registry?: string;
  /** "@scope" -> registry URL */
  scopes: Map<string, string>;
  /** "//host/path/" prefix -> Authorization header value */
  auth: Map<string, string>;
}

const emptyConfig = (): NpmrcConfig => ({ scopes: new Map(), auth: new Map() });

function parseLines(text: string): [string, string][] {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#') && !l.startsWith(';') && l.includes('='))
    .map((l) => {
      const at = l.indexOf('=');
      const value = l
        .slice(at + 1)
        .trim()
        .replace(/^"(.*)"$/, '$1');
      return [l.slice(0, at).trim(), value];
    });
}

const httpsUrl = (v: string): string | undefined => {
  try {
    const u = new URL(v);
    return u.protocol === 'https:' && !u.username && !u.password ? v.replace(/\/+$/, '') : undefined;
  } catch {
    return undefined;
  }
};

/**
 * Merge one npmrc file into `into`. Credentials and ${ENV} expansion are honoured only for the
 * user's own file (`trusted`): a repository's .npmrc must never be able to read secrets from the
 * environment or attach them to a host it chooses.
 */
export function applyNpmrc(into: NpmrcConfig, text: string, trusted: boolean, env: NodeJS.ProcessEnv): void {
  for (const [key, raw] of parseLines(text)) {
    const value = trusted ? raw.replace(/\$\{(\w+)\}/g, (_, n: string) => env[n] ?? '') : raw;
    if (key === 'registry') {
      const url = httpsUrl(value);
      if (url) into.registry = url;
      continue;
    }
    const scoped = /^(@[^:]+):registry$/.exec(key);
    if (scoped) {
      const url = httpsUrl(value);
      if (url) into.scopes.set(scoped[1]!, url);
      continue;
    }
    const auth = /^(\/\/.+\/):(_authToken|_auth)$/.exec(key);
    if (auth && trusted && value)
      into.auth.set(auth[1]!, auth[2] === '_authToken' ? `Bearer ${value}` : `Basic ${value}`);
  }
}

export async function loadNpmrc(
  cwd: string,
  env: NodeJS.ProcessEnv = process.env,
  home: string = os.homedir(),
): Promise<NpmrcConfig> {
  const config = emptyConfig();
  // Project file last so its registry choice wins, as with npm.
  const files: [string, boolean][] = [
    [path.join(home, '.npmrc'), true],
    [path.join(cwd, '.npmrc'), false],
  ];
  for (const [file, trusted] of files) {
    try {
      applyNpmrc(config, await fs.readFile(file, 'utf8'), trusted, env);
    } catch {
      // No file: nothing to merge.
    }
  }
  return config;
}

/** Authorization header for a URL, only over HTTPS and only under the exact configured prefix. */
export function authHeaderFor(config: NpmrcConfig, url: string): string | undefined {
  const u = new URL(url);
  if (u.protocol !== 'https:') return undefined;
  const target = `//${u.host}${u.pathname}`;
  let best: [string, string] | undefined;
  for (const entry of config.auth)
    if (target.startsWith(entry[0]) && (!best || entry[0].length > best[0].length)) best = entry;
  return best?.[1];
}

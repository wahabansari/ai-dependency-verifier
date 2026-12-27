import { authHeaderFor, type NpmrcConfig } from '../registry/npmrc.js';
import path from 'node:path';
import { sigstoreVerifier, type BundleVerifier } from '../security/provenance-verify.js';
import { FileCache } from '../cache/cache.js';
import type { FailOn } from './types.js';
import { OsvClient, OSV_BASE } from '../security/osv-client.js';
import { RegistryClient, DEFAULT_REGISTRY } from '../registry/client.js';
import { DEFAULT_TARBALL_LIMITS, type TarballLimits } from '../registry/tarball.js';
import { DEFAULT_POLICY, type Policy } from '../policy/thresholds.js';
import { HttpClient } from '../utils/http.js';
import { createLogger, type Logger } from '../utils/logger.js';
import { defaultCacheDir } from '../utils/paths.js';

export interface RunOptions {
  cwd: string;
  offline: boolean;
  noCache: boolean;
  timeoutMs: number;
  concurrency: number;
  failOn: FailOn;
  verbose: boolean;
  quiet: boolean;
  alternatives: 'auto' | 'always' | 'never';
  source?: string;
  codeFile?: string;
  /** Scan only dependencies that differ from this git ref. */
  changedSince?: string;
  /** Cryptographically verify provenance attestations with Sigstore. */
  verifyProvenance?: boolean;
}

export interface Context {
  opts: RunOptions;
  policy: Policy;
  http: HttpClient;
  registry: RegistryClient;
  osv: OsvClient;
  cache: FileCache;
  log: Logger;
  limits: TarballLimits;
  toolVersion: string;
  bundleVerifier: BundleVerifier;
  /** Names of the external services contacted, for the report's source list. */
  contacted: Set<string>;
}

export interface ContextOverrides {
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  cacheDir?: string;
  registryUrl?: string;
  osvUrl?: string;
  limits?: Partial<TarballLimits>;
  retries?: number;
  log?: Logger;
  /** Private registries, from --use-npmrc. */
  npmrc?: NpmrcConfig;
  bundleVerifier?: BundleVerifier;
}

export const DEFAULT_RUN_OPTIONS: RunOptions = {
  cwd: process.cwd(),
  offline: false,
  noCache: false,
  timeoutMs: 15_000,
  concurrency: 6,
  failOn: 'block',
  alternatives: 'auto',
  verbose: false,
  quiet: false,
};

export function createContext(
  toolVersion: string,
  opts: Partial<RunOptions> = {},
  policy: Policy = DEFAULT_POLICY,
  overrides: ContextOverrides = {},
): Context {
  const full: RunOptions = { ...DEFAULT_RUN_OPTIONS, ...opts };
  const log = overrides.log ?? createLogger({ verbose: full.verbose, quiet: full.quiet });
  const cache = new FileCache({ dir: overrides.cacheDir ?? defaultCacheDir(), disabled: full.noCache });
  const http = new HttpClient({
    timeoutMs: full.timeoutMs,
    retries: overrides.retries ?? 3,
    offline: full.offline,
    cache,
    logger: log,
    userAgent: `depverify/${toolVersion}`,
    ...(overrides.npmrc ? { authFor: (url: string) => authHeaderFor(overrides.npmrc!, url) } : {}),
    ...(overrides.fetchImpl ? { fetchImpl: overrides.fetchImpl } : {}),
    ...(overrides.sleep ? { sleep: overrides.sleep } : {}),
  });
  const ttlMs = policy.cacheTtlSeconds * 1000;
  return {
    opts: full,
    policy,
    http,
    cache,
    log,
    registry: new RegistryClient(
      http,
      ttlMs,
      overrides.registryUrl ?? overrides.npmrc?.registry ?? DEFAULT_REGISTRY,
      overrides.npmrc?.scopes,
    ),
    osv: new OsvClient(http, overrides.osvUrl ?? OSV_BASE, ttlMs, Math.min(full.concurrency, 6)),
    limits: { ...DEFAULT_TARBALL_LIMITS, ...overrides.limits },
    toolVersion,
    bundleVerifier:
      overrides.bundleVerifier ??
      sigstoreVerifier(path.join(overrides.cacheDir ?? defaultCacheDir(), 'sigstore-tuf')),
    contacted: new Set(),
  };
}

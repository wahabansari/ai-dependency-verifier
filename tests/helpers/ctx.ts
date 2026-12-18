import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createContext, type ContextOverrides, type RunOptions } from '../../src/core/context.js';
import { DEFAULT_POLICY, PolicySchema, type Policy } from '../../src/policy/thresholds.js';
import { silentLogger } from '../../src/utils/logger.js';
import type { MockNpm } from './mock-npm.js';

export function tmpDir(prefix = 'depverify-test-'): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function testContext(
  npm: MockNpm,
  opts: Partial<RunOptions> = {},
  policy: Partial<Policy> = {},
  overrides: ContextOverrides = {},
) {
  return createContext(
    '0.0.0-test',
    { noCache: true, ...opts },
    PolicySchema.parse({ ...DEFAULT_POLICY, ...policy }),
    {
      fetchImpl: npm.fetch,
      sleep: async () => {},
      cacheDir: tmpDir('depverify-cache-'),
      retries: 2,
      log: silentLogger,
      ...overrides,
    },
  );
}

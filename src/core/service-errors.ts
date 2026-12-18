import {
  DepverifyError,
  HttpError,
  InvalidResponseError,
  NetworkError,
  OfflineMissError,
  errorMessage,
} from './errors.js';
import { makeFinding } from './findings.js';
import type { Finding } from './types.js';

/** Convert an external-service failure into an honest UNKNOWN finding. Rethrows programmer errors. */
export function serviceFinding(err: unknown, pkg: string, what: string, version?: string): Finding {
  if (err instanceof OfflineMissError) {
    return makeFinding({
      rule: 'service.offline-miss',
      check: what,
      status: 'UNKNOWN',
      severity: 'medium',
      package: pkg,
      ...(version ? { version } : {}),
      description: `${what} could not be performed: offline mode and no cached data.`,
      evidence: [errorMessage(err)],
      source: 'local cache',
      recommendation: 'Run once without --offline to populate the cache.',
      incomplete: true,
    });
  }
  if (err instanceof HttpError || err instanceof NetworkError || err instanceof InvalidResponseError) {
    return makeFinding({
      rule: 'service.unavailable',
      check: what,
      status: 'UNKNOWN',
      severity: 'high',
      package: pkg,
      ...(version ? { version } : {}),
      description: `${what} could not be completed: ${errorMessage(err)}`,
      evidence: [err instanceof HttpError ? `HTTP status ${err.status}` : err.name],
      source: 'network',
      recommendation: 'Retry later. This result is NOT a clean bill of health.',
      incomplete: true,
    });
  }
  if (err instanceof DepverifyError) throw err;
  throw err;
}

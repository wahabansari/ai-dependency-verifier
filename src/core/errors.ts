export type ErrorKind =
  'usage' | 'config' | 'http' | 'network' | 'offline-miss' | 'invalid-response' | 'archive' | 'internal';

export class DepverifyError extends Error {
  constructor(
    message: string,
    readonly kind: ErrorKind,
    readonly exitCode: number = kind === 'usage' || kind === 'config' ? 2 : 4,
    options?: { cause?: unknown },
  ) {
    super(message, options);
    this.name = 'DepverifyError';
  }
}

export class HttpError extends DepverifyError {
  constructor(
    message: string,
    readonly status: number,
    readonly url: string,
    readonly retryAfterMs?: number,
  ) {
    super(message, 'http', 3);
    this.name = 'HttpError';
  }
}

export class NetworkError extends DepverifyError {
  constructor(message: string, cause?: unknown) {
    super(message, 'network', 3, { cause });
    this.name = 'NetworkError';
  }
}

export class OfflineMissError extends DepverifyError {
  constructor(what: string) {
    super(`Offline mode: "${what}" is not in the local cache.`, 'offline-miss', 3);
    this.name = 'OfflineMissError';
  }
}

export class InvalidResponseError extends DepverifyError {
  constructor(message: string, cause?: unknown) {
    super(message, 'invalid-response', 3, { cause });
    this.name = 'InvalidResponseError';
  }
}

export class ArchiveError extends DepverifyError {
  constructor(
    message: string,
    readonly reason:
      'corrupt' | 'truncated' | 'too-large' | 'too-many-files' | 'path' | 'host' | 'protocol' | 'integrity',
  ) {
    super(message, 'archive', 1);
    this.name = 'ArchiveError';
  }
}

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

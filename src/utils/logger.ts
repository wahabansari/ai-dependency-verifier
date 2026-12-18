export interface Logger {
  info(msg: string): void;
  debug(msg: string): void;
  warn(msg: string): void;
}

/** Logs to stderr only; never prints environment data. */
export function createLogger(opts: { verbose: boolean; quiet: boolean }): Logger {
  return {
    info: (m) => {
      if (!opts.quiet) process.stderr.write(`${m}\n`);
    },
    debug: (m) => {
      if (opts.verbose && !opts.quiet) process.stderr.write(`[debug] ${m}\n`);
    },
    warn: (m) => {
      if (!opts.quiet) process.stderr.write(`warning: ${m}\n`);
    },
  };
}

export const silentLogger: Logger = { info: () => {}, debug: () => {}, warn: () => {} };

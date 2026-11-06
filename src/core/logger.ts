import type { Logger } from "./types.js";

export const silentLogger: Logger = {
  debug() {},
  info() {},
  warn() {},
};

/** Logs to stderr so stdout stays clean for machine-readable report output. */
export function consoleLogger(opts: { verbose?: boolean } = {}): Logger {
  const emit = (level: string, message: string, data?: unknown): void => {
    const line = `[${level}] ${message}`;
    if (data === undefined) console.error(line);
    else console.error(line, data);
  };
  return {
    debug: (m, d) => {
      if (opts.verbose) emit("debug", m, d);
    },
    info: (m, d) => emit("info", m, d),
    warn: (m, d) => emit("warn", m, d),
  };
}

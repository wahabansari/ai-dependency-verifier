import type { Report } from '../../core/types.js';

/** Stable, documented schema: see docs/cli-reference.md ("JSON report"). */
export function renderJson(report: Report): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

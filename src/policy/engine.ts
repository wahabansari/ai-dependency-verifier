import { STATUS_RANK, worstStatus } from '../core/types.js';
import type { FailOn, Finding, PackageResult, Report, ResultLabel, Status } from '../core/types.js';
import { overrideFor } from './rules.js';
import type { Policy } from './thresholds.js';

export const EXIT = { OK: 0, BLOCKED: 1, USAGE: 2, INCOMPLETE: 3, INTERNAL: 4 } as const;

/** Apply policy overrides without mutating inputs. */
export function applyPolicy(findings: readonly Finding[], policy: Policy): Finding[] {
  return findings.map((f) => {
    const o = overrideFor(f, policy);
    return o
      ? { ...f, status: o.status, severity: o.severity, ...(o.suppressed ? { suppressed: true } : {}) }
      : f;
  });
}

const emptyCounts = (): Record<Status, number> => ({ PASS: 0, WARN: 0, BLOCK: 0, UNKNOWN: 0, SKIPPED: 0 });

export function summarize(findings: readonly Finding[], packages: readonly PackageResult[]) {
  const findingSummary = emptyCounts();
  for (const f of findings) findingSummary[f.status]++;
  const summary = emptyCounts();
  for (const p of packages) summary[p.status]++;
  return { summary, findingSummary };
}

/** Recompute each package's status from its findings (worst wins). */
export function finalizePackages(
  packages: readonly PackageResult[],
  findings: readonly Finding[],
): PackageResult[] {
  return packages.map((p) => {
    const mine = findings.filter(
      (f) =>
        f.package === p.name &&
        (f.version === undefined || p.version === undefined || f.version === p.version),
    );
    return { ...p, status: mine.length ? worstStatus(mine.map((f) => f.status)) : 'PASS' };
  });
}

const THRESHOLD: Record<FailOn, number> = {
  block: STATUS_RANK.BLOCK,
  warn: STATUS_RANK.WARN,
  unknown: STATUS_RANK.UNKNOWN,
};

export interface Decision {
  result: ResultLabel;
  exitCode: number;
}

/**
 * Exit codes: 1 when any finding reaches the --fail-on threshold; otherwise 3 when a
 * service outage made the scan incomplete (offline mode is an explicit choice and is not an outage);
 * otherwise 0. UNKNOWN is never converted to PASS: the label becomes INCOMPLETE.
 */
export function decide(findings: readonly Finding[], failOn: FailOn, offline: boolean): Decision {
  const limit = THRESHOLD[failOn];
  const failing = findings.some((f) => !f.suppressed && STATUS_RANK[f.status] >= limit);
  const blocked = findings.some((f) => f.status === 'BLOCK' && !f.suppressed);
  const incomplete = findings.some((f) => f.status === 'UNKNOWN' || f.incomplete);
  const outage = findings.some((f) => f.incomplete);
  const warned = findings.some((f) => f.status === 'WARN');
  const result: ResultLabel = blocked
    ? 'BLOCKED'
    : incomplete
      ? 'INCOMPLETE'
      : warned
        ? 'WARNINGS'
        : 'PASSED';
  if (failing) return { result, exitCode: EXIT.BLOCKED };
  if (outage && !offline) return { result, exitCode: EXIT.INCOMPLETE };
  return { result, exitCode: EXIT.OK };
}

export type { Report };

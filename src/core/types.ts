import type { Recommendation } from '../advisor/types.js';

export type Status = 'PASS' | 'WARN' | 'BLOCK' | 'UNKNOWN' | 'SKIPPED';
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type FailOn = 'block' | 'warn' | 'unknown';
export type OutputFormat = 'terminal' | 'json' | 'sarif';

export interface Location {
  file: string;
  line: number;
  column: number;
}

export interface Finding {
  id: string;
  rule: string;
  check: string;
  status: Status;
  severity: Severity;
  package: string;
  version?: string;
  description: string;
  evidence: string[];
  source: string;
  recommendation?: string;
  reference?: string;
  location?: Location;
  timestamp: string;
  /** True when the check could not finish because a service/cache was unavailable. */
  incomplete?: boolean;
  /** True when the user's policy file suppressed or downgraded this finding. */
  suppressed?: boolean;
}

export interface PackageResult {
  name: string;
  version?: string;
  requested?: string;
  direct: boolean;
  status: Status;
}

export type ResultLabel = 'PASSED' | 'WARNINGS' | 'BLOCKED' | 'INCOMPLETE';

export interface Report {
  schemaVersion: '1';
  tool: { name: string; version: string };
  generatedAt: string;
  command: 'verify' | 'scan';
  target: string;
  packages: PackageResult[];
  findings: Finding[];
  summary: Record<Status, number>;
  findingSummary: Record<Status, number>;
  result: ResultLabel;
  exitCode: number;
  notChecked: string[];
  /** Advisory-only comparison with alternatives; never affects result or exit code. */
  recommendations: Recommendation[];
  stats: Record<string, number | string>;
  sources: { name: string; url: string; queriedAt?: string }[];
}

export const STATUS_RANK: Record<Status, number> = { SKIPPED: 0, PASS: 1, UNKNOWN: 2, WARN: 3, BLOCK: 4 };

export function worstStatus(statuses: Status[]): Status {
  let worst: Status = 'SKIPPED';
  for (const s of statuses) if (STATUS_RANK[s] > STATUS_RANK[worst]) worst = s;
  return worst;
}

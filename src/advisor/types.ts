export interface VulnCounts {
  critical: number;
  high: number;
  moderate: number;
  low: number;
  unknown: number;
  total: number;
}

export interface ProjectHints {
  usesTypeScript: boolean;
  /** `engines.node` range of the scanned project, if declared. */
  nodeRange?: string;
  /** Names already declared in the project's package.json. */
  declared: string[];
}

export interface PackageProfile {
  name: string;
  /** The version the facts below refer to (installed/locked/requested for the current package; latest for candidates). */
  version: string;
  latest?: string;
  created?: string;
  lastRelease?: string;
  daysSinceLastRelease?: number;
  releasesLast12Months: number;
  weeklyDownloads?: number;
  deprecated?: string;
  license?: string;
  hasTypes: boolean;
  hasInstallScript: boolean;
  nodeEngine?: string;
  /** `type` field of package.json ("module" packages may not work with require()). */
  moduleType?: string;
  vulns: VulnCounts;
  /** Facts that could not be established (service errors, offline). */
  missing: string[];
}

export interface ScorePart {
  label: string;
  points: number;
  max: number;
  why: string;
}

export interface Score {
  /** 0-100, computed over the parts that could be evaluated. */
  total: number;
  parts: ScorePart[];
  capped?: string;
}

export interface Candidate {
  profile: PackageProfile;
  score: Score;
  /** Why it was suggested, e.g. the npm search query. */
  foundBy: string;
  description?: string;
  notes: string[];
}

export type Verdict = 'KEEP' | 'CONSIDER' | 'REPLACE' | 'NO_ALTERNATIVES' | 'UNKNOWN';

export interface Recommendation {
  package: string;
  triggers: string[];
  current: { profile: PackageProfile; score: Score };
  alternatives: Candidate[];
  verdict: Verdict;
  best?: string;
  /** Plain-language advice, ready to print. */
  summary: string;
  upgrade?: { from: string; to: string; reason: string };
  caveats: string[];
}

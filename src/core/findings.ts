import { createHash } from 'node:crypto';
import type { Finding, Location, Severity, Status } from './types.js';

export interface FindingInput {
  rule: string;
  check: string;
  status: Status;
  severity: Severity;
  package: string;
  version?: string;
  description: string;
  evidence?: string[];
  source: string;
  recommendation?: string;
  reference?: string;
  location?: Location;
  incomplete?: boolean;
}

export function makeFinding(input: FindingInput): Finding {
  const loc = input.location ? `${input.location.file}:${input.location.line}:${input.location.column}` : '';
  const id = createHash('sha256')
    .update([input.rule, input.package, input.version ?? '', input.description, loc].join('\u0000'))
    .digest('hex')
    .slice(0, 12);
  return {
    id: `${input.rule}#${id}`,
    rule: input.rule,
    check: input.check,
    status: input.status,
    severity: input.severity,
    package: input.package,
    ...(input.version !== undefined ? { version: input.version } : {}),
    description: input.description,
    evidence: input.evidence ?? [],
    source: input.source,
    ...(input.recommendation !== undefined ? { recommendation: input.recommendation } : {}),
    ...(input.reference !== undefined ? { reference: input.reference } : {}),
    ...(input.location !== undefined ? { location: input.location } : {}),
    timestamp: new Date().toISOString(),
    ...(input.incomplete ? { incomplete: true } : {}),
  };
}

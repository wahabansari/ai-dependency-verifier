import type { Finding, Severity, Status } from '../core/types.js';
import type { Policy } from './thresholds.js';

/** Rules whose outcome the policy file can never weaken. */
export const IMMUTABLE_RULES = new Set([
  'package.not-found',
  'version.missing',
  'version.invalid',
  'integrity.mismatch',
  'signature.invalid',
  'provenance.invalid',
  'tarball.unsafe',
  'import.incompatible',
]);

export interface Override {
  status: Status;
  severity: Severity;
  suppressed?: boolean;
}

/** Map a raw finding onto the user's policy. Returns undefined when unchanged. */
export function overrideFor(f: Finding, policy: Policy): Override | undefined {
  if (IMMUTABLE_RULES.has(f.rule)) return undefined;
  switch (f.rule) {
    case 'scripts.lifecycle':
      if (policy.lifecycleScripts === 'info' || policy.allowScripts.includes(f.package))
        return { status: 'PASS', severity: 'info' };
      return undefined;
    case 'scripts.suspicious':
      if (policy.allowScripts.includes(f.package))
        return { status: 'PASS', severity: 'info', suppressed: true };
      return policy.suspiciousScripts === 'block' ? { status: 'BLOCK', severity: 'high' } : undefined;
    case 'provenance.missing':
      return policy.missingProvenance === 'warn' ? { status: 'WARN', severity: 'low' } : undefined;
    case 'identity.typosquat':
      return policy.typosquat === 'info' ? { status: 'PASS', severity: 'info' } : undefined;
    case 'identity.new-package':
    case 'version.too-new':
      return policy.cooldownAction === 'block' ? { status: 'BLOCK', severity: 'high' } : undefined;
    case 'license.denied':
      return policy.licenseAction === 'block' ? { status: 'BLOCK', severity: 'high' } : undefined;
    case 'import.undeclared':
      return policy.undeclaredImport === 'block' ? { status: 'BLOCK', severity: 'high' } : undefined;
    default:
      return undefined;
  }
}

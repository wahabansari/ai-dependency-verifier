import { z } from 'zod';
import fs from 'node:fs/promises';
import path from 'node:path';
import { DepverifyError } from '../core/errors.js';

export const VULN_LEVELS = ['critical', 'high', 'moderate', 'low', 'none'] as const;

export const PolicySchema = z
  .object({
    /** Advisories at or above this severity BLOCK. 'none' downgrades all to WARN. */
    vulnBlockSeverity: z.enum(VULN_LEVELS).default('critical'),
    /** Unknown-severity advisories: WARN (default) or BLOCK. */
    unknownSeverityVuln: z.enum(['warn', 'block']).default('warn'),
    lifecycleScripts: z.enum(['warn', 'info']).default('warn'),
    suspiciousScripts: z.enum(['warn', 'block']).default('warn'),
    missingProvenance: z.enum(['info', 'warn']).default('info'),
    typosquat: z.enum(['warn', 'info']).default('warn'),
    undeclaredImport: z.enum(['warn', 'block']).default('warn'),
    /** Package names whose lifecycle-script findings are downgraded to info (explicit allow-list). */
    allowScripts: z.array(z.string()).default([]),
    /** Advisory ids to ignore. Ignored advisories are still listed as suppressed. */
    ignoreAdvisories: z.array(z.string()).default([]),
    popularPackages: z.array(z.string()).default([]),
    /** Cooldown: warn about packages first published fewer than N days ago (0 disables). */
    minPackageAgeDays: z.number().int().min(0).max(3650).default(30),
    /** Cooldown: warn about versions published fewer than N days ago (0 disables). */
    minVersionAgeDays: z.number().int().min(0).max(3650).default(3),
    /** What a cooldown violation does. */
    cooldownAction: z.enum(['warn', 'block']).default('warn'),
    /** SPDX ids. If non-empty, every other license is flagged. */
    allowedLicenses: z.array(z.string()).default([]),
    blockedLicenses: z.array(z.string()).default([]),
    licenseAction: z.enum(['warn', 'block']).default('warn'),
    cacheTtlSeconds: z
      .number()
      .int()
      .min(0)
      .max(30 * 86400)
      .default(3600),
  })
  .strict();

export type Policy = z.infer<typeof PolicySchema>;

export const DEFAULT_POLICY: Policy = PolicySchema.parse({});

export const CONFIG_FILE = '.depverifyrc.json';

export async function loadPolicy(cwd: string): Promise<{ policy: Policy; file?: string }> {
  const file = path.join(cwd, CONFIG_FILE);
  let raw: string;
  try {
    raw = await fs.readFile(file, 'utf8');
  } catch {
    return { policy: DEFAULT_POLICY };
  }
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch (err) {
    throw new DepverifyError(`${CONFIG_FILE} is not valid JSON.`, 'config', 2, { cause: err });
  }
  const parsed = z.object({ policy: PolicySchema.optional() }).strict().safeParse(json);
  if (!parsed.success) {
    const msg = parsed.error.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`).join('; ');
    throw new DepverifyError(`Invalid ${CONFIG_FILE}: ${msg}`, 'config', 2);
  }
  return { policy: parsed.data.policy ?? DEFAULT_POLICY, file };
}

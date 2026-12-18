import fs from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { DepverifyError } from '../core/errors.js';

const DepMap = z.record(z.string(), z.string()).optional().catch(undefined);

const PackageJsonSchema = z.looseObject({
  name: z.string().optional().catch(undefined),
  version: z.string().optional().catch(undefined),
  dependencies: DepMap,
  devDependencies: DepMap,
  optionalDependencies: DepMap,
  peerDependencies: DepMap,
  bundleDependencies: z
    .union([z.array(z.string()), z.boolean()])
    .optional()
    .catch(undefined),
  workspaces: z.unknown().optional(),
});

export type ProjectPackageJson = z.infer<typeof PackageJsonSchema>;

export interface DeclaredDependency {
  name: string;
  range: string;
  section: 'dependencies' | 'devDependencies' | 'optionalDependencies' | 'peerDependencies';
}

export async function readProjectPackageJson(cwd: string): Promise<ProjectPackageJson> {
  const file = path.join(cwd, 'package.json');
  let raw: string;
  try {
    raw = await fs.readFile(file, 'utf8');
  } catch {
    throw new DepverifyError(`No package.json found in ${cwd}.`, 'usage');
  }
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch (err) {
    throw new DepverifyError(`package.json in ${cwd} is not valid JSON.`, 'usage', 2, { cause: err });
  }
  const parsed = PackageJsonSchema.safeParse(json);
  if (!parsed.success) throw new DepverifyError('package.json must be a JSON object.', 'usage');
  return parsed.data;
}

export function declaredDependencies(pkg: ProjectPackageJson): DeclaredDependency[] {
  const sections = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'] as const;
  const out: DeclaredDependency[] = [];
  for (const section of sections) {
    for (const [name, range] of Object.entries(pkg[section] ?? {})) out.push({ name, range, section });
  }
  return out;
}

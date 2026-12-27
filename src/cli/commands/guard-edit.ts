import fs from 'node:fs/promises';
import path from 'node:path';
import type { ExtractedPackages } from './guard.js';

export const EDIT_TOOLS = new Set(['Edit', 'Write', 'MultiEdit']);
const SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies'] as const;

interface Replacement {
  old_string?: unknown;
  new_string?: unknown;
  replace_all?: unknown;
}
export interface EditInput extends Replacement {
  file_path?: unknown;
  content?: unknown;
  edits?: unknown;
}

function applyReplacement(text: string, r: Replacement): string {
  if (typeof r.old_string !== 'string' || typeof r.new_string !== 'string') return text;
  const next = r.new_string;
  if (r.replace_all === true) return text.split(r.old_string).join(next);
  // A function replacement keeps "$" sequences literal.
  return text.replace(r.old_string, () => next);
}

function dependencies(text: string): Map<string, string> | undefined {
  try {
    const doc = JSON.parse(text) as Record<string, Record<string, unknown> | undefined>;
    const out = new Map<string, string>();
    for (const s of SECTIONS)
      for (const [name, range] of Object.entries(doc[s] ?? {}))
        if (typeof range === 'string') out.set(name, range);
    return out;
  } catch {
    return undefined;
  }
}

/** Dependencies that are new or have a new range in `after`. */
export function addedDependencies(before: string, after: string): ExtractedPackages {
  const out: ExtractedPackages = { specs: [], ignored: [] };
  const next = dependencies(after);
  if (!next) return out;
  const prev = dependencies(before) ?? new Map<string, string>();
  for (const [name, range] of next) {
    if (prev.get(name) === range) continue;
    const nonRegistry =
      /^(file|link|workspace|portal|git|git\+[a-z]+|github|https?|ssh):/i.test(range) ||
      /^[\w.-]+\/[\w.-]+/.test(range);
    if (nonRegistry) out.ignored.push(`${name}@${range}`);
    else out.specs.push(`${name}@${range || 'latest'}`);
  }
  return out;
}

/**
 * For an assistant file-edit tool call: which dependencies would this edit add to package.json?
 * Reads the current file only; never writes.
 */
export async function packagesFromEdit(input: EditInput, cwd: string): Promise<ExtractedPackages> {
  const none: ExtractedPackages = { specs: [], ignored: [] };
  if (typeof input.file_path !== 'string') return none;
  const file = path.resolve(cwd, input.file_path);
  if (path.basename(file) !== 'package.json' || file.split(path.sep).includes('node_modules')) return none;
  let before = '';
  try {
    before = await fs.readFile(file, 'utf8');
  } catch {
    // New file: everything in it is new.
  }
  let after = before;
  if (typeof input.content === 'string') after = input.content;
  else if (Array.isArray(input.edits))
    for (const e of input.edits) after = applyReplacement(after, e as Replacement);
  else after = applyReplacement(after, input);
  return addedDependencies(before, after);
}

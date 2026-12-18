import type { Report } from '../../core/types.js';

/** What a package-manager command line asks to install or execute. */
export interface ExtractedPackages {
  specs: string[];
  /** Arguments that look like packages but are not registry packages (git, URL, path); never verified here. */
  ignored: string[];
}

const SEPARATORS = /&&|\|\||;|\||\r?\n/;
const INSTALL_VERBS = new Set(['install', 'i', 'add', 'in', 'ins', 'isntall']);
const VALUE_FLAGS = new Set([
  '--registry', '--prefix', '--workspace', '-w', '--cwd', '-C', '--tag', '--loglevel', '--userconfig',
  '--cache', '--filter', '-F', '--dir', '--store-dir', '--save-prefix',
]); // prettier-ignore
const PACKAGE_FLAGS = new Set(['-p', '--package']);

/** Minimal shell-style tokenizer: understands single/double quotes, nothing else. */
export function tokenize(segment: string): string[] {
  const tokens: string[] = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(segment)) !== null) tokens.push(m[1] ?? m[2] ?? m[3] ?? '');
  return tokens;
}

function isRegistrySpec(t: string): boolean {
  if (!t || t.startsWith('-') || t.startsWith('.') || t.startsWith('/') || t.startsWith('~')) return false;
  if (/^[A-Za-z]:[\\/]/.test(t) || t.includes('\\')) return false;
  if (/^(git\+|github:|gitlab:|bitbucket:|https?:|file:|link:|workspace:|portal:|git:|ssh:)/i.test(t))
    return false;
  if (/^[\w.-]+\/[\w.-]+(#.*)?$/.test(t)) return false; // user/repo shorthand
  if (t.endsWith('.tgz') || t.endsWith('.tar.gz')) return false;
  if (/^\w+=/.test(t)) return false; // ENV=value
  return /^(@[\w.-]+\/)?[\w.-]+(@.+)?$|^[\w.-]+@npm:.+$/.test(t);
}

function collect(tokens: string[], start: number, mode: 'install' | 'exec', out: ExtractedPackages): void {
  // With -p/--package the first positional is the binary to run, not a package.
  let explicitPackages = false;
  for (let i = start; i < tokens.length; i++) {
    const t = tokens[i]!;
    if (t === '--') continue;
    if (PACKAGE_FLAGS.has(t)) {
      explicitPackages = true;
      const v = tokens[++i];
      if (v) (isRegistrySpec(v) ? out.specs : out.ignored).push(v);
      continue;
    }
    if (t.startsWith('--package=')) {
      explicitPackages = true;
      const v = t.slice('--package='.length);
      (isRegistrySpec(v) ? out.specs : out.ignored).push(v);
      continue;
    }
    if (VALUE_FLAGS.has(t)) {
      i++;
      continue;
    }
    if (t.startsWith('-')) continue;
    if (mode === 'exec' && explicitPackages) break;
    if (isRegistrySpec(t)) out.specs.push(t);
    else out.ignored.push(t);
    // `npx <package> <args...>`: only the first positional is a package.
    if (mode === 'exec') break;
  }
}

/** Find packages that a shell command would install or run. Pure, no I/O. */
export function extractPackages(command: string): ExtractedPackages {
  const out: ExtractedPackages = { specs: [], ignored: [] };
  for (const segment of command.split(SEPARATORS)) {
    const tokens = tokenize(segment.trim());
    let i = 0;
    while (i < tokens.length && /^\w+=/.test(tokens[i]!)) i++; // leading ENV=value
    const [bin, verb] = [tokens[i]?.replace(/\.(cmd|exe)$/i, ''), tokens[i + 1]];
    if (!bin) continue;
    if (
      (bin === 'npm' || bin === 'pnpm' || bin === 'bun' || bin === 'yarn') &&
      verb &&
      INSTALL_VERBS.has(verb)
    ) {
      if (bin === 'yarn' && verb !== 'add') continue;
      collect(tokens, i + 2, 'install', out);
    } else if (bin === 'npm' && (verb === 'exec' || verb === 'x')) collect(tokens, i + 2, 'exec', out);
    else if ((bin === 'pnpm' || bin === 'yarn') && verb === 'dlx') collect(tokens, i + 2, 'exec', out);
    else if (bin === 'npx' || bin === 'bunx') collect(tokens, i + 1, 'exec', out);
  }
  return { specs: [...new Set(out.specs)], ignored: [...new Set(out.ignored)] };
}

export interface GuardDecision {
  deny: boolean;
  /** Text for the AI/user. Empty when nothing needs saying. */
  message: string;
}

/** Turn a report into a hook decision. Deny only when the report says the run failed on a finding (exit 1). */
export function decideGuard(report: Report, ignored: string[]): GuardDecision {
  const bad = report.findings.filter(
    (f) => f.status === 'BLOCK' || f.status === 'WARN' || (f.status === 'UNKNOWN' && f.incomplete),
  );
  const lines: string[] = [];
  const deny = report.exitCode === 1;
  if (deny) lines.push('depverify BLOCKED this install: at least one package failed verification.');
  else if (bad.length) lines.push('depverify warnings for this install (not blocking):');
  for (const f of bad.slice(0, 12)) {
    lines.push(
      `- [${f.status}] ${f.package}${f.version ? `@${f.version}` : ''}: ${f.description.split('\n')[0]}${f.recommendation ? ` Recommendation: ${f.recommendation}` : ''}`,
    );
  }
  if (bad.length > 12)
    lines.push(`- ...and ${bad.length - 12} more finding(s). Run "depverify verify" for the full report.`);
  if (report.exitCode === 3)
    lines.push('Some checks could not run (service unavailable); the result is INCOMPLETE, not safe.');
  if (ignored.length && (deny || bad.length))
    lines.push(`Not verified (not registry packages): ${ignored.join(', ')}`);
  if (deny)
    lines.push(
      'Do not install these packages. Tell the user what failed, and pick a real, verified package/version (for example with "depverify verify <name>").',
    );
  return { deny, message: lines.join('\n') };
}

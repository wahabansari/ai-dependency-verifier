export const LIFECYCLE_SCRIPTS = [
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'prepublish',
  'prepublishOnly',
] as const;
/** Scripts that npm runs on the *consumer's* machine when installing a registry package. */
export const CONSUMER_SCRIPTS = new Set(['preinstall', 'install', 'postinstall']);

export interface ScriptHit {
  /** Stable pattern id. */
  id: string;
  reason: string;
  /** Where the pattern matched. */
  origin: string;
  snippet: string;
}

interface Pattern {
  id: string;
  re: RegExp;
  reason: string;
}

const PATTERNS: Pattern[] = [
  {
    id: 'pipe-to-shell',
    re: /\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b/i,
    reason: 'downloads content and pipes it to a shell',
  },
  {
    id: 'network-download',
    re: /\b(curl|wget|Invoke-WebRequest|iwr|certutil\s+-urlcache|bitsadmin)\b/i,
    reason: 'uses a command-line downloader during installation',
  },
  {
    id: 'powershell-encoded',
    re: /powershell[^\n]*\s-(enc|encodedcommand)\b/i,
    reason: 'runs an encoded PowerShell command',
  },
  {
    id: 'base64-exec',
    re: /(base64\s+(-d|--decode)|atob\(|Buffer\.from\([^)]*,\s*['"]base64['"]\))/i,
    reason: 'decodes base64 data (common in obfuscated payloads)',
  },
  { id: 'eval', re: /\b(eval|new\s+Function)\s*\(/, reason: 'evaluates dynamically built code' },
  { id: 'node-eval', re: /\bnode\s+(-e|--eval|-p|--print)\b/, reason: 'runs inline code through node -e' },
  {
    id: 'child-process',
    re: /\b(child_process|execSync|spawnSync|execFileSync)\b|require\(\s*['"](node:)?child_process['"]\s*\)/,
    reason: 'spawns child processes',
  },
  {
    id: 'env-secrets',
    re: /(process\.env\.(NPM_TOKEN|GITHUB_TOKEN|GH_TOKEN|AWS_[A-Z_]+|[A-Z_]*(SECRET|PASSWORD|API_?KEY|TOKEN)[A-Z_]*)|\$\{?(NPM_TOKEN|GITHUB_TOKEN|AWS_[A-Z_]+)\}?)/,
    reason: 'reads environment variables that commonly hold secrets',
  },
  {
    id: 'sensitive-paths',
    re: /(\.ssh[\\/]|\.npmrc|\.aws[\\/]credentials|\.gitconfig|\/etc\/passwd|id_rsa|\.env\b)/,
    reason: 'references files that commonly hold credentials',
  },
  {
    id: 'system-modify',
    re: /(\brm\s+-rf\s+(\/|~|\$HOME)|\bchmod\s+(-R\s+)?[0-7]*7[0-7]*\s|\b(crontab|launchctl|schtasks|reg\s+add|systemctl\s+enable)\b)/i,
    reason: 'modifies system locations or persistence mechanisms',
  },
  {
    id: 'hex-obfuscation',
    re: /(\\x[0-9a-f]{2}){10,}|(\\u[0-9a-f]{4}){8,}/i,
    reason: 'contains long hex/unicode escape sequences (obfuscation indicator)',
  },
];

export function scanText(text: string, origin: string): ScriptHit[] {
  const hits: ScriptHit[] = [];
  for (const p of PATTERNS) {
    // pipe-to-shell is a stronger form of network-download; avoid double-reporting.
    if (p.id === 'network-download' && hits.some((h) => h.id === 'pipe-to-shell' && h.origin === origin))
      continue;
    const m = p.re.exec(text);
    if (m) hits.push({ id: p.id, reason: p.reason, origin, snippet: m[0].slice(0, 120) });
  }
  return hits;
}

export interface LifecycleScript {
  name: string;
  command: string;
  consumerRuns: boolean;
}

export function extractLifecycleScripts(scripts: Record<string, string> | undefined): LifecycleScript[] {
  if (!scripts) return [];
  return LIFECYCLE_SCRIPTS.filter((n) => typeof scripts[n] === 'string' && scripts[n]!.trim() !== '').map(
    (name) => ({
      name,
      command: scripts[name] as string,
      consumerRuns: CONSUMER_SCRIPTS.has(name),
    }),
  );
}

/** Files that a script command invokes through node (e.g. "node scripts/install.js"). */
export function referencedNodeFiles(command: string): string[] {
  const out: string[] = [];
  for (const m of command.matchAll(/\bnode\s+(?:--?[\w-]+\s+)*(\.?\/?[\w@./-]+\.(?:c|m)?js)\b/g)) {
    out.push((m[1] as string).replace(/^\.\//, ''));
  }
  return out;
}

export interface ScriptAnalysis {
  scripts: LifecycleScript[];
  hits: ScriptHit[];
}

/** Heuristic analysis. Never executes anything; `files` are tarball contents when available. */
export function analyzeScripts(
  scripts: Record<string, string> | undefined,
  files?: Map<string, string>,
): ScriptAnalysis {
  const lifecycle = extractLifecycleScripts(scripts);
  const hits: ScriptHit[] = [];
  for (const s of lifecycle) {
    hits.push(...scanText(s.command, `scripts.${s.name}`));
    if (!s.consumerRuns || !files) continue;
    for (const ref of referencedNodeFiles(s.command)) {
      const body = files.get(ref);
      if (body !== undefined) hits.push(...scanText(body.slice(0, 512 * 1024), `${ref} (run by ${s.name})`));
    }
  }
  return { scripts: lifecycle, hits };
}

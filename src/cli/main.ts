import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Command, CommanderError, Option } from 'commander';
import { createContext, type ContextOverrides, type Context } from '../core/context.js';
import { DepverifyError, errorMessage } from '../core/errors.js';
import { runScan, runVerify } from '../core/orchestrator.js';
import type { FailOn, OutputFormat, Report } from '../core/types.js';
import { loadPolicy } from '../policy/thresholds.js';
import { renderJson } from './formatters/json.js';
import { renderSarif } from './formatters/sarif.js';
import { renderTerminal } from './formatters/terminal.js';
import { detectPackageManager, installArgs, installExact, type Runner } from '../core/installer.js';
import { readProjectPackageJson } from '../parser/package-json.js';
import { applicable, planFixes, renderFixPlan } from '../core/fix.js';
import { serveMcp } from '../mcp/server.js';
import { loadNpmrc } from '../registry/npmrc.js';
import { runDoctor } from './commands/doctor.js';
import { GUARD_EXIT, commandFromHookInput, runGuard, guardPackages } from './commands/guard-run.js';
import { packagesFromEdit } from './commands/guard-edit.js';
import { ALL_TARGETS, applyInit, planInit, renderPlan, type InitTarget } from '../integrations/init.js';

export interface MainDeps {
  overrides?: ContextOverrides;
  stdout?: (s: string) => void;
  stderr?: (s: string) => void;
  env?: NodeJS.ProcessEnv;
  isTTY?: boolean;
  /** Reads all of stdin (used by `guard`); injectable for tests. */
  readStdin?: () => Promise<string>;
  /** Runs the package manager for `add` / `fix --write`; injectable for tests. */
  runInstall?: Runner;
}

interface GlobalOpts {
  cwd: string;
  format: OutputFormat;
  output?: string;
  source?: string;
  codeFile?: string;
  offline?: boolean;
  cache: boolean;
  verbose?: boolean;
  quiet?: boolean;
  timeout: number;
  maxConcurrency: number;
  failOn: FailOn;
  alternatives: 'auto' | 'always' | 'never';
  useNpmrc?: boolean;
  verifyProvenance?: boolean;
}

async function readAllStdin(): Promise<string> {
  if (process.stdin.isTTY) return '';
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

export async function readToolVersion(): Promise<string> {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const pkg = JSON.parse(await fs.readFile(path.join(here, '..', '..', 'package.json'), 'utf8')) as {
    version: string;
  };
  return pkg.version;
}

function parseIntOption(name: string, min: number, max: number) {
  return (v: string): number => {
    const n = Number(v);
    if (!Number.isInteger(n) || n < min || n > max)
      throw new DepverifyError(`--${name} must be an integer between ${min} and ${max}.`, 'usage');
    return n;
  };
}

async function emit(
  report: Report,
  o: GlobalOpts,
  deps: Required<Pick<MainDeps, 'stdout'>> & { color: boolean },
): Promise<void> {
  const text =
    o.format === 'json'
      ? renderJson(report)
      : o.format === 'sarif'
        ? renderSarif(report)
        : renderTerminal(report, { color: deps.color && !o.output, verbose: !!o.verbose });
  if (o.output) {
    const target = path.resolve(o.cwd, o.output);
    const dir = path.dirname(target);
    try {
      const st = await fs.stat(dir);
      if (!st.isDirectory()) throw new Error('not a directory');
    } catch {
      throw new DepverifyError(`Output directory does not exist: ${dir}`, 'usage');
    }
    try {
      await fs.writeFile(target, text, { encoding: 'utf8' });
    } catch (err) {
      throw new DepverifyError(`Cannot write output file ${target}: ${errorMessage(err)}`, 'usage');
    }
    if (!o.quiet) deps.stdout(`Report written to ${target}\n`);
  } else {
    deps.stdout(text);
  }
}

async function devDependencyNames(cwd: string): Promise<Set<string>> {
  const pkg = await readProjectPackageJson(cwd);
  return new Set(Object.keys(pkg.devDependencies ?? {}));
}

async function buildContext(o: GlobalOpts, version: string, deps: MainDeps): Promise<Context> {
  const cwd = path.resolve(o.cwd);
  const { policy } = await loadPolicy(cwd);
  return createContext(
    version,
    {
      cwd,
      offline: !!o.offline,
      noCache: !o.cache,
      timeoutMs: o.timeout * 1000,
      concurrency: o.maxConcurrency,
      failOn: o.failOn,
      alternatives: o.alternatives,
      verbose: !!o.verbose,
      quiet: !!o.quiet,
      ...(o.source ? { source: o.source } : {}),
      ...(o.codeFile ? { codeFile: o.codeFile } : {}),
      ...(o.verifyProvenance ? { verifyProvenance: true } : {}),
    },
    policy,
    o.useNpmrc ? { ...deps.overrides, npmrc: await loadNpmrc(cwd, deps.env ?? process.env) } : deps.overrides,
  );
}

export async function main(argv: string[], deps: MainDeps = {}): Promise<number> {
  const stdout = deps.stdout ?? ((s: string) => void process.stdout.write(s));
  const stderr = deps.stderr ?? ((s: string) => void process.stderr.write(s));
  const env = deps.env ?? process.env;
  const color = !env.NO_COLOR && env.TERM !== 'dumb' && (deps.isTTY ?? !!process.stdout.isTTY);
  const version = await readToolVersion();
  let exitCode = 0;

  const program = new Command('depverify')
    .description('Verify npm packages recommended by AI coding assistants before you install them.')
    .version(version, '--version', 'print the version')
    .exitOverride()
    .configureOutput({ writeOut: stdout, writeErr: stderr })
    .option('--cwd <dir>', 'project directory', process.cwd())
    .addOption(
      new Option('--format <format>', 'terminal | json | sarif')
        .choices(['terminal', 'json', 'sarif'])
        .default('terminal'),
    )
    .option('--output <file>', 'write the report to a file instead of stdout')
    .option('--source <path>', 'source file or directory whose imports are checked')
    .option('--code-file <file>', 'a single code file whose imports are checked')
    .option('--use-npmrc', 'use private/scoped registries from .npmrc (tokens only from your user file)')
    .option('--verify-provenance', 'cryptographically verify provenance attestations (Sigstore)')
    .option('--offline', 'use only cached data; never touch the network')
    .option('--no-cache', 'do not read or write the local cache')
    .option('--verbose', 'show passing findings and debug output')
    .option('--quiet', 'suppress progress and informational output')
    .option('--timeout <seconds>', 'per-request timeout in seconds', parseIntOption('timeout', 1, 300), 15)
    .option('--max-concurrency <n>', 'maximum parallel requests', parseIntOption('max-concurrency', 1, 32), 6)
    .addOption(
      new Option('--alternatives <mode>', 'compare with alternative packages: auto | always | never')
        .choices(['auto', 'always', 'never'])
        .default('auto'),
    )
    .addOption(
      new Option('--fail-on <level>', 'lowest finding status that fails the run')
        .choices(['block', 'warn', 'unknown'])
        .default('block'),
    );

  const opts = (): GlobalOpts => program.opts<GlobalOpts>();

  program
    .command('verify')
    .description('Verify one or more npm packages, e.g. "lodash@4.17.21" or "@scope/pkg@^1"')
    .argument('<specs...>', 'package specs')
    .action(async (specs: string[]) => {
      const o = opts();
      const ctx = await buildContext(o, version, deps);
      if (!o.quiet && o.format !== 'terminal') ctx.log.info(`Verifying ${specs.join(', ')}...`);
      const report = await runVerify(specs, ctx);
      await emit(report, o, { stdout, color });
      exitCode = report.exitCode;
    });

  program
    .command('scan')
    .description('Scan the project in --cwd (package.json + package-lock.json + source imports)')
    .option('--changed-only', 'only check dependencies added or changed since --base (needs git)')
    .option('--base <ref>', 'git ref that --changed-only compares against', 'HEAD')
    .action(async (s: { changedOnly?: boolean; base: string }) => {
      const o = opts();
      const ctx = await buildContext(o, version, deps);
      if (s.changedOnly) ctx.opts.changedSince = s.base;
      if (!o.quiet) ctx.log.info(`Scanning ${path.resolve(o.cwd)} ...`);
      const report = await runScan(ctx);
      await emit(report, o, { stdout, color });
      exitCode = report.exitCode;
    });

  program
    .command('guard')
    .description(
      'Hook for AI coding tools: verify packages in an install command before it runs (exit 2 = deny)',
    )
    .option(
      '--command <cmd>',
      'shell command to check (default: read a Claude Code PreToolUse hook payload from stdin)',
    )
    .action(async (cmdOpts: { command?: string }) => {
      const o = opts();
      let command = cmdOpts.command;
      try {
        if (command === undefined) {
          const raw = await (deps.readStdin ?? readAllStdin)();
          if (!raw.trim())
            throw new Error('no hook payload on stdin. Use --command "<shell command>" to test by hand.');
          const parsed = commandFromHookInput(raw);
          if (parsed.skip) return;
          if (parsed.edit) {
            const found = await packagesFromEdit(parsed.edit, path.resolve(o.cwd));
            if (found.specs.length === 0) return;
            const ectx = await buildContext({ ...o, alternatives: 'never', quiet: true }, version, deps);
            exitCode = await guardPackages(found, ectx, { stdout, stderr });
            return;
          }
          if (parsed.command === undefined) return;
          command = parsed.command;
        }
        // Advice would only slow the hook down; guard always skips it and keeps output machine-friendly.
        const ctx = await buildContext({ ...o, alternatives: 'never', quiet: true }, version, deps);
        exitCode = await runGuard(command, ctx, { stdout, stderr });
      } catch (err) {
        stderr(`depverify guard: ${errorMessage(err)} (allowing the command)\n`);
        exitCode = GUARD_EXIT.error;
      }
    });

  program
    .command('init')
    .description('Set up AI-assistant integration files in --cwd (dry run unless --write)')
    .option('--claude', 'Claude Code: guard hook (.claude/settings.json), skill, CLAUDE.md block')
    .option('--agents', 'AGENTS.md block (Codex, Cursor, Copilot agents and others read it)')
    .option('--cursor', 'Cursor rule file (.cursor/rules/depverify.mdc)')
    .option('--copilot', 'GitHub Copilot instructions block')
    .option('--ci', 'GitHub Actions workflow running "depverify scan"')
    .option('--mcp', 'MCP server entry in .mcp.json')
    .option('--all', 'all of the above')
    .option('--write', 'actually write the files (default is a dry run)')
    .action(async (i: Record<string, boolean | undefined>) => {
      const o = opts();
      const targets = i.all ? ALL_TARGETS : ALL_TARGETS.filter((t: InitTarget) => i[t]);
      if (targets.length === 0)
        throw new DepverifyError(
          'Choose at least one target: --claude, --agents, --cursor, --copilot, --ci, --mcp or --all.',
          'usage',
        );
      const cwd = path.resolve(o.cwd);
      const actions = await planInit(cwd, targets);
      if (i.write) await applyInit(actions);
      stdout(renderPlan(actions, cwd, !!i.write));
    });

  program
    .command('add')
    .description('Verify packages, then install the exact verified versions (lifecycle scripts disabled)')
    .argument('<specs...>', 'package specs')
    .option('-D, --save-dev', 'add to devDependencies')
    .option('--yes', 'install even with warnings or incomplete checks (never with BLOCK findings)')
    .option('--run-scripts', 'let the package manager run lifecycle scripts')
    .option('--dry-run', 'verify and show the install command without running it')
    .action(
      async (
        specs: string[],
        a: { saveDev?: boolean; yes?: boolean; runScripts?: boolean; dryRun?: boolean },
      ) => {
        const o = opts();
        const ctx = await buildContext(o, version, deps);
        const report = await runVerify(specs, ctx);
        await emit(report, o, { stdout, color });
        const blocked = report.findings.some((f) => f.status === 'BLOCK' && !f.suppressed);
        const unsupported = report.packages.filter(
          (x) => !x.version || x.name.startsWith('pypi:') || x.requested?.includes('@npm:'),
        );
        if (blocked || unsupported.length) {
          stderr('Not installing: verification failed or a spec is not a registry package.\n');
          exitCode = 1;
          return;
        }
        if (report.result !== 'PASSED' && !a.yes) {
          stderr(`Not installing: the result is ${report.result}. Review it, then re-run with --yes.\n`);
          exitCode = 1;
          return;
        }
        const exact = report.packages.map((x) => `${x.name}@${x.version}`);
        const install = { dev: !!a.saveDev, runScripts: !!a.runScripts };
        if (a.dryRun) {
          const pm = await detectPackageManager(ctx.opts.cwd);
          stdout(`Would run: ${pm} ${installArgs(pm, exact, install).join(' ')}\n`);
          return;
        }
        const res = await installExact(ctx.opts.cwd, exact, install, deps.runInstall);
        stdout(`Ran: ${res.command}\n`);
        exitCode = res.code === 0 ? 0 : 4;
      },
    );

  program
    .command('fix')
    .description('Plan upgrades for vulnerable dependencies (changes nothing unless --write)')
    .option('--write', 'install the direct, same-major upgrades (lifecycle scripts disabled)')
    .option('--allow-major', 'with --write, also apply major version upgrades')
    .action(async (f: { write?: boolean; allowMajor?: boolean }) => {
      const o = opts();
      const ctx = await buildContext({ ...o, alternatives: 'never' }, version, deps);
      const report = await runScan(ctx);
      const items = await planFixes(ctx, report);
      stdout(o.format === 'json' ? `${JSON.stringify(items, null, 2)}\n` : renderFixPlan(items));
      if (report.result === 'INCOMPLETE') {
        stderr('The scan was incomplete, so this plan may be missing vulnerabilities.\n');
        exitCode = 3;
      }
      const todo = applicable(items, !!f.allowMajor);
      if (!f.write || todo.length === 0) return;
      const check = await runVerify(todo, ctx);
      if (check.findings.some((x) => x.status === 'BLOCK' && !x.suppressed)) {
        await emit(check, o, { stdout, color });
        stderr('Not installing: an upgrade target failed verification.\n');
        exitCode = 1;
        return;
      }
      // Keep devDependencies in devDependencies.
      const dev = await devDependencyNames(ctx.opts.cwd);
      const isDev = (spec: string) => dev.has(spec.slice(0, spec.lastIndexOf('@')));
      for (const group of [false, true]) {
        const specs = todo.filter((spec) => isDev(spec) === group);
        if (specs.length === 0) continue;
        const res = await installExact(ctx.opts.cwd, specs, { dev: group }, deps.runInstall);
        stdout(`Ran: ${res.command}\n`);
        if (res.code !== 0) exitCode = 4;
      }
    });

  program
    .command('mcp')
    .description('Run as a Model Context Protocol server over stdio (read-only tools for AI assistants)')
    .action(async () => {
      const o = opts();
      const make = (over: Partial<Context['opts']>) =>
        buildContext({ ...o, ...(over.cwd ? { cwd: over.cwd } : {}), quiet: true }, version, deps).then(
          (ctx) => {
            if (over.codeFile) ctx.opts.codeFile = over.codeFile;
            if (over.alternatives) ctx.opts.alternatives = over.alternatives;
            return ctx;
          },
        );
      await serveMcp(process.stdin, stdout, make, version);
    });

  program
    .command('doctor')
    .description('Check the local environment, network access and cache')
    .action(async () => {
      const o = opts();
      const ctx = await buildContext(o, version, deps);
      const res = await runDoctor(ctx, o.cwd);
      stdout(o.format === 'json' ? `${JSON.stringify(res, null, 2)}\n` : res.text);
      exitCode = res.exitCode;
    });

  try {
    await program.parseAsync(argv, { from: 'user' });
    return exitCode;
  } catch (err) {
    if (err instanceof CommanderError) {
      if (['commander.helpDisplayed', 'commander.help', 'commander.version'].includes(err.code)) return 0;
      return 2;
    }
    if (err instanceof DepverifyError) {
      stderr(`error: ${err.message}\n`);
      return err.exitCode === 1 ? 4 : err.exitCode;
    }
    stderr(`internal error: ${errorMessage(err)}\n`);
    return 4;
  }
}

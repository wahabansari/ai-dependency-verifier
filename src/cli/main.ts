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
import { runDoctor } from './commands/doctor.js';
import { GUARD_EXIT, commandFromHookInput, runGuard } from './commands/guard-run.js';
import { ALL_TARGETS, applyInit, planInit, renderPlan, type InitTarget } from '../integrations/init.js';

export interface MainDeps {
  overrides?: ContextOverrides;
  stdout?: (s: string) => void;
  stderr?: (s: string) => void;
  env?: NodeJS.ProcessEnv;
  isTTY?: boolean;
  /** Reads all of stdin (used by `guard`); injectable for tests. */
  readStdin?: () => Promise<string>;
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
    },
    policy,
    deps.overrides,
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
    .action(async () => {
      const o = opts();
      const ctx = await buildContext(o, version, deps);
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
          if (parsed.skip || parsed.command === undefined) return;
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
    .option('--all', 'all of the above')
    .option('--write', 'actually write the files (default is a dry run)')
    .action(async (i: Record<string, boolean | undefined>) => {
      const o = opts();
      const targets = i.all ? ALL_TARGETS : ALL_TARGETS.filter((t: InitTarget) => i[t]);
      if (targets.length === 0)
        throw new DepverifyError(
          'Choose at least one target: --claude, --agents, --cursor, --copilot, --ci or --all.',
          'usage',
        );
      const cwd = path.resolve(o.cwd);
      const actions = await planInit(cwd, targets);
      if (i.write) await applyInit(actions);
      stdout(renderPlan(actions, cwd, !!i.write));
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

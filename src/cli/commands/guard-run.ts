import type { Context } from '../../core/context.js';
import { runVerify } from '../../core/orchestrator.js';
import { decideGuard, extractPackages, type ExtractedPackages } from './guard.js';
import { EDIT_TOOLS, type EditInput } from './guard-edit.js';

export const GUARD_EXIT = { allow: 0, error: 1, deny: 2 } as const;
const SHELL_TOOLS = new Set(['Bash', 'PowerShell']);

export interface GuardIO {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
}

/** Pull the command out of a Claude Code PreToolUse hook payload. */
export function commandFromHookInput(raw: string): { command?: string; edit?: EditInput; skip: boolean } {
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    throw new Error(
      'stdin is not valid JSON (expected a Claude Code PreToolUse hook payload; use --command to test by hand).',
    );
  }
  if (!data || typeof data !== 'object') throw new Error('hook payload is not an object.');
  const d = data as { tool_name?: unknown; tool_input?: EditInput & { command?: unknown } };
  if (typeof d.tool_name === 'string' && EDIT_TOOLS.has(d.tool_name))
    return typeof d.tool_input?.file_path === 'string' ? { edit: d.tool_input, skip: false } : { skip: true };
  if (typeof d.tool_name === 'string' && !SHELL_TOOLS.has(d.tool_name)) return { skip: true };
  const cmd = d.tool_input?.command;
  return typeof cmd === 'string' ? { command: cmd, skip: false } : { skip: true };
}

/**
 * Verify what a shell command would install. Protocol (Claude Code hooks):
 * exit 2 + stderr = block, exit 0 = allow. Internal problems fail OPEN (exit 1, non-blocking) on purpose,
 * so a broken guard never freezes the assistant; they are always printed to stderr.
 */
export async function runGuard(command: string, ctx: Context, io: GuardIO): Promise<number> {
  return guardPackages(extractPackages(command), ctx, io);
}

export async function guardPackages(
  { specs, ignored }: ExtractedPackages,
  ctx: Context,
  io: GuardIO,
): Promise<number> {
  if (specs.length === 0) return GUARD_EXIT.allow;
  try {
    const report = await runVerify(specs, ctx);
    const decision = decideGuard(report, ignored);
    if (decision.deny) {
      io.stderr(`${decision.message}\n`);
      return GUARD_EXIT.deny;
    }
    if (decision.message) {
      io.stdout(
        `${JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', additionalContext: decision.message } })}\n`,
      );
    }
    return GUARD_EXIT.allow;
  } catch (err) {
    io.stderr(`depverify guard could not verify (${(err as Error).message}); allowing the command.\n`);
    return GUARD_EXIT.error;
  }
}

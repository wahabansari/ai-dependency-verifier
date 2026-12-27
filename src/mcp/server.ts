import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { renderTerminal } from '../cli/formatters/terminal.js';
import type { Context, RunOptions } from '../core/context.js';
import { errorMessage } from '../core/errors.js';
import { planFixes, renderFixPlan } from '../core/fix.js';
import { runScan, runVerify } from '../core/orchestrator.js';

/** A minimal Model Context Protocol server over stdio (newline-delimited JSON-RPC 2.0). Read-only tools. */
export type ContextFactory = (opts: Partial<RunOptions>) => Promise<Context>;

const PROTOCOLS = ['2025-06-18', '2025-03-26', '2024-11-05'];
const str = { type: 'string' } as const;

export const TOOLS = [
  {
    name: 'verify_packages',
    description:
      'Verify npm (or "pypi:name") packages before adding them: existence, version, integrity, advisories, age, and alternatives. Optionally check that imports in a code snippet exist.',
    inputSchema: {
      type: 'object',
      properties: {
        packages: { type: 'array', items: str, minItems: 1, description: 'e.g. ["zod@3.23.8"]' },
        code: { type: 'string', description: 'TypeScript/JavaScript source whose imports should be checked' },
        project: { type: 'string', description: 'project directory (for policy and fit)' },
      },
      required: ['packages'],
    },
  },
  {
    name: 'scan_project',
    description: 'Scan a project directory (package.json, lockfile, source imports).',
    inputSchema: { type: 'object', properties: { project: str }, required: [] },
  },
  {
    name: 'plan_fixes',
    description: 'Propose upgrades for vulnerable dependencies. Changes nothing.',
    inputSchema: { type: 'object', properties: { project: str }, required: [] },
  },
] as const;

async function callTool(name: string, args: Record<string, unknown>, make: ContextFactory): Promise<string> {
  const cwd = typeof args.project === 'string' ? args.project : undefined;
  const base: Partial<RunOptions> = cwd ? { cwd } : {};
  if (name === 'verify_packages') {
    const packages = args.packages;
    if (!Array.isArray(packages) || !packages.every((p): p is string => typeof p === 'string'))
      throw new Error('"packages" must be a list of strings.');
    let dir: string | undefined;
    try {
      if (typeof args.code === 'string' && args.code) {
        dir = await fs.mkdtemp(path.join(os.tmpdir(), 'depverify-mcp-'));
        const file = path.join(dir, 'snippet.tsx');
        await fs.writeFile(file, args.code, 'utf8');
        base.codeFile = file;
      }
      const report = await runVerify(packages, await make(base));
      return renderTerminal(report, { color: false, verbose: false });
    } finally {
      if (dir) await fs.rm(dir, { recursive: true, force: true });
    }
  }
  if (name === 'scan_project')
    return renderTerminal(await runScan(await make(base)), { color: false, verbose: false });
  if (name === 'plan_fixes') {
    const ctx = await make({ ...base, alternatives: 'never' });
    return renderFixPlan(await planFixes(ctx, await runScan(ctx)));
  }
  throw new Error(`Unknown tool "${name}".`);
}

interface Request {
  id?: number | string | null;
  method?: string;
  params?: Record<string, unknown>;
}

/** Returns the response for one message, or undefined for notifications. */
export async function handleMessage(
  line: string,
  make: ContextFactory,
  version: string,
): Promise<object | undefined> {
  let req: Request;
  try {
    req = JSON.parse(line) as Request;
  } catch {
    return { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } };
  }
  if (!req || typeof req !== 'object' || req.id === undefined) return undefined;
  const reply = (result: object) => ({ jsonrpc: '2.0', id: req.id, result });
  const fail = (code: number, message: string) => ({ jsonrpc: '2.0', id: req.id, error: { code, message } });
  switch (req.method) {
    case 'initialize': {
      const asked = String(req.params?.protocolVersion ?? '');
      return reply({
        protocolVersion: PROTOCOLS.includes(asked) ? asked : PROTOCOLS[0],
        capabilities: { tools: {} },
        serverInfo: { name: 'depverify', version },
      });
    }
    case 'ping':
      return reply({});
    case 'tools/list':
      return reply({ tools: TOOLS });
    case 'tools/call': {
      const name = String(req.params?.name ?? '');
      if (!TOOLS.some((t) => t.name === name)) return fail(-32602, `Unknown tool "${name}".`);
      try {
        const text = await callTool(name, (req.params?.arguments ?? {}) as Record<string, unknown>, make);
        return reply({ content: [{ type: 'text', text }] });
      } catch (err) {
        return reply({ content: [{ type: 'text', text: `error: ${errorMessage(err)}` }], isError: true });
      }
    }
    default:
      return fail(-32601, `Method not found: ${req.method}`);
  }
}

export async function serveMcp(
  input: NodeJS.ReadableStream,
  write: (s: string) => void,
  make: ContextFactory,
  version: string,
): Promise<void> {
  const rl = createInterface({ input, crlfDelay: Infinity });
  for await (const line of rl) {
    if (!line.trim()) continue;
    const res = await handleMessage(line, make, version);
    if (res) write(`${JSON.stringify(res)}\n`);
  }
}

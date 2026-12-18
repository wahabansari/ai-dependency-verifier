import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { applyInit, planInit, upsertBlock } from '../../src/integrations/init.js';
import { MARKDOWN_BLOCK, MARK_END, MARK_START } from '../../src/integrations/templates.js';
import { tmpDir } from '../helpers/ctx.js';

describe('upsertBlock', () => {
  it('creates, appends and replaces without touching other content', () => {
    expect(upsertBlock(undefined, MARKDOWN_BLOCK)).toBe(MARKDOWN_BLOCK);
    const appended = upsertBlock('# Mine\n\nkeep me\n', MARKDOWN_BLOCK);
    expect(appended.startsWith('# Mine\n\nkeep me\n\n')).toBe(true);
    const stale = `before\n${MARK_START}\nold text\n${MARK_END}\nafter\n`;
    const replaced = upsertBlock(stale, MARKDOWN_BLOCK);
    expect(replaced.startsWith('before\n')).toBe(true);
    expect(replaced.endsWith('\nafter\n')).toBe(true);
    expect(replaced).not.toMatch(/old text/);
    expect(replaced.match(new RegExp(MARK_START, 'g'))).toHaveLength(1);
  });
});

describe('planInit / applyInit', () => {
  it('is a dry run until applied, and idempotent afterwards', async () => {
    const cwd = tmpDir();
    const plan = await planInit(cwd, ['claude', 'agents', 'cursor', 'copilot', 'ci']);
    expect(plan.every((a) => a.kind === 'create')).toBe(true);
    expect(fs.readdirSync(cwd)).toEqual([]); // planning wrote nothing
    await applyInit(plan);
    const again = await planInit(cwd, ['claude', 'agents', 'cursor', 'copilot', 'ci']);
    expect(again.every((a) => a.kind === 'unchanged')).toBe(true);
  });

  it('merges the hook into existing settings and keeps everything else', async () => {
    const cwd = tmpDir();
    fs.mkdirSync(path.join(cwd, '.claude'));
    const file = path.join(cwd, '.claude', 'settings.json');
    fs.writeFileSync(
      file,
      JSON.stringify({ model: 'x', hooks: { PreToolUse: [{ matcher: 'Edit', hooks: [] }], Stop: [] } }),
    );
    await applyInit(await planInit(cwd, ['claude']));
    const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
    expect(doc.model).toBe('x');
    expect(doc.hooks.Stop).toEqual([]);
    expect(doc.hooks.PreToolUse).toHaveLength(2);
    expect(JSON.stringify(doc.hooks.PreToolUse[1])).toContain('depverify guard');
  });

  it('refuses to touch invalid settings.json', async () => {
    const cwd = tmpDir();
    fs.mkdirSync(path.join(cwd, '.claude'));
    fs.writeFileSync(path.join(cwd, '.claude', 'settings.json'), '{ nope');
    await expect(planInit(cwd, ['claude'])).rejects.toThrow(/not valid JSON/);
    expect(fs.readFileSync(path.join(cwd, '.claude', 'settings.json'), 'utf8')).toBe('{ nope');
  });

  it('appends to an existing CLAUDE.md and leaves foreign files alone', async () => {
    const cwd = tmpDir();
    fs.writeFileSync(path.join(cwd, 'CLAUDE.md'), '# Project rules\nuse tabs\n');
    fs.mkdirSync(path.join(cwd, '.cursor', 'rules'), { recursive: true });
    fs.writeFileSync(path.join(cwd, '.cursor', 'rules', 'depverify.mdc'), 'my own file');
    const plan = await planInit(cwd, ['claude', 'cursor']);
    expect(plan.find((a) => a.file.endsWith('depverify.mdc'))?.kind).toBe('skip');
    await applyInit(plan);
    const md = fs.readFileSync(path.join(cwd, 'CLAUDE.md'), 'utf8');
    expect(md.startsWith('# Project rules\nuse tabs\n')).toBe(true);
    expect(md).toContain(MARK_START);
    expect(fs.readFileSync(path.join(cwd, '.cursor', 'rules', 'depverify.mdc'), 'utf8')).toBe('my own file');
  });
});

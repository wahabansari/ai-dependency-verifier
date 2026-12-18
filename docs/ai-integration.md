# Using depverify with AI coding assistants

`depverify` is an ordinary command-line tool. It does not run "inside" the AI and it has no AI of its own. An assistant (or you) **calls** it. There are three ways to make that happen, from strongest to weakest:

| Mechanism                                                                                            | Who triggers depverify                                   | Enforced?                                                                             |
| ---------------------------------------------------------------------------------------------------- | -------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| **Hook** (`depverify guard`, Claude Code)                                                            | the assistant's tool runtime, before every shell command | **Yes**: a failing package makes the command be refused, even if the assistant forgot |
| **Instructions / skill** (`CLAUDE.md`, `AGENTS.md`, Cursor rule, Copilot instructions, Claude skill) | the assistant, because it was told to                    | No: depends on the assistant following the text                                       |
| **CI** (`depverify scan` in GitHub Actions)                                                          | your pipeline, on every pull request                     | Yes, at merge time                                                                    |

Install it once, globally (`npm install -g ai-dependency-verifier`) or per project (`npm install -D ai-dependency-verifier`; then use `npx depverify ...`). A hook runs `depverify guard`, so it must be on the `PATH` of the tool that runs the hook (global install, or a project-local install plus a `PATH` that includes `node_modules/.bin`).

## One command to set everything up

```bash
depverify init --claude --agents --cursor --copilot --ci     # dry run: shows what would change
depverify init --claude --agents --write                     # apply
```

`init` never overwrites your files: JSON settings are merged (invalid JSON aborts without writing), markdown files get one clearly marked block (`<!-- depverify:start -->` ... `<!-- depverify:end -->`) that is replaced on re-run, and a file with the same name that depverify did not generate is skipped. Running it twice changes nothing.

| Target      | Writes                                                                                                                   |
| ----------- | ------------------------------------------------------------------------------------------------------------------------ |
| `--claude`  | `.claude/settings.json` (PreToolUse hook `depverify guard`), `.claude/skills/depverify/SKILL.md`, a block in `CLAUDE.md` |
| `--agents`  | a block in `AGENTS.md` (read by Codex, Cursor, Copilot agent and others)                                                 |
| `--cursor`  | `.cursor/rules/depverify.mdc`                                                                                            |
| `--copilot` | a block in `.github/copilot-instructions.md`                                                                             |
| `--ci`      | `.github/workflows/depverify.yml`                                                                                        |

## What the guard does

`depverify guard` receives a Claude Code `PreToolUse` payload on stdin (or `--command "<cmd>"` for testing), finds the packages that the shell command would **install or execute**, verifies them, and answers with the hook protocol:

- **exit 2 + message on stderr**: the command is refused and the message goes back to the assistant ("package does not exist", "integrity mismatch", ...). Default threshold: BLOCK findings (`--fail-on` applies).
- **exit 0**, optionally with a JSON `additionalContext` message: allowed; warnings (advisories, deprecation) are passed to the assistant.
- **exit 1** (non-blocking): the guard itself failed (bad payload, internal error, registry down). It **fails open on purpose** so a broken tool never freezes your assistant; the reason is printed to stderr.

Recognised commands: `npm install|i|add`, `pnpm add|install`, `yarn add`, `bun add|install`, and the "run a package" forms `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `npm exec`. Git/URL/path/tarball arguments are listed as "not verified" (they are not registry packages). A bare `npm install` (everything in package.json) installs nothing new and is not checked: run `depverify scan` for that.

Try it without any assistant:

```bash
depverify guard --command "npm install lodash@4.17.21 some-invented-package"; echo $?     # 2
echo '{"tool_name":"Bash","tool_input":{"command":"npm i zod"}}' | depverify guard        # hook payload
```

## What this does NOT cover

- The guard sees **shell commands only**. If an assistant edits `package.json` directly with a file-editing tool, the guard does not see it. The instructions tell the assistant to run `depverify scan` afterwards and CI catches it at the pull request. Neither is a guarantee.
- Hooks were tested here with simulated payloads and the real registry; they were **not** tested inside a live Claude Code, Cursor or Copilot session. Confirm in your own setup that the hook fires (a deliberate install of a made-up package name is a good check).
- The `additionalContext` reply for warnings depends on your Claude Code version supporting it; the blocking path (exit 2) is the long-standing hook contract.
- Other assistants have no equivalent of a pre-execution hook; for those the instruction files and CI are the available mechanisms.

## Why not a "skill only"?

A skill/instruction is only read when the assistant decides to follow it. The hook runs regardless. Use both: the hook as the safety net, the instructions so the assistant also verifies _imports_ (`--code-file`) and reads the alternatives report.

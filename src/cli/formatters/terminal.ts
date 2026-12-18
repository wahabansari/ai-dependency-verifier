import { renderRecommendations } from './recommendations.js';
import type { Finding, Report, Status } from '../../core/types.js';

export interface TerminalOptions {
  color: boolean;
  verbose: boolean;
}

const LINE = '-'.repeat(35);

function paint(on: boolean) {
  const wrap = (code: string) => (s: string) => (on ? `\u001b[${code}m${s}\u001b[0m` : s);
  return {
    red: wrap('31'),
    yellow: wrap('33'),
    green: wrap('32'),
    cyan: wrap('36'),
    dim: wrap('2'),
    bold: wrap('1'),
  };
}

const ORDER: Status[] = ['BLOCK', 'WARN', 'UNKNOWN', 'PASS', 'SKIPPED'];

export function renderTerminal(report: Report, opts: TerminalOptions): string {
  const c = paint(opts.color);
  const colorFor = (s: Status) =>
    s === 'BLOCK'
      ? c.red
      : s === 'WARN'
        ? c.yellow
        : s === 'PASS'
          ? c.green
          : s === 'UNKNOWN'
            ? c.cyan
            : c.dim;
  const out: string[] = [];
  out.push(c.bold('AI DEPENDENCY VERIFIER'), LINE, '');
  out.push(`${report.command === 'scan' ? 'Project' : 'Target'}: ${report.target}`);
  out.push(`Packages scanned: ${report.packages.length}`, '');
  for (const s of ['PASS', 'WARN', 'BLOCK', 'UNKNOWN', 'SKIPPED'] as Status[]) {
    if (s === 'SKIPPED' && report.summary.SKIPPED === 0) continue;
    out.push(colorFor(s)(`${s}: ${report.summary[s]}`));
  }
  out.push('', LINE);

  const shown = report.findings
    .filter(
      (f) =>
        opts.verbose ||
        (f.status !== 'PASS' && f.status !== 'SKIPPED') ||
        (f.status === 'SKIPPED' && f.rule === 'spec.unsupported'),
    )
    .sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status));
  for (const f of shown) out.push('', ...renderFinding(f, c, colorFor), '', LINE);

  out.push(...renderRecommendations(report.recommendations, c.bold, c.dim));
  out.push('', `FINAL RESULT: ${finalLabel(report, c)}`, '');
  const blocks = report.findingSummary.BLOCK;
  if (report.result === 'BLOCKED')
    out.push(
      `${blocks} blocking finding${blocks === 1 ? '' : 's'}.`,
      'Review the report before installing dependencies.',
    );
  else if (report.result === 'INCOMPLETE')
    out.push(
      'Some checks could not be completed (UNKNOWN). This is NOT a clean result.',
      'Do not treat it as safe; resolve the UNKNOWN items or re-run when services are reachable.',
    );
  else if (report.result === 'WARNINGS')
    out.push(`${report.findingSummary.WARN} warning(s) need manual review.`);
  else out.push('No blocking findings among the checks that ran. This does not guarantee a package is safe.');
  if (opts.verbose || report.result !== 'PASSED') {
    out.push('', 'Not checked / limits:');
    for (const n of report.notChecked) out.push(`  - ${n}`);
  }
  out.push(
    '',
    c.dim(
      `Sources: ${report.sources.map((s) => `${s.name}${s.queriedAt ? ` @ ${s.queriedAt}` : ''}`).join(', ') || 'none (no network)'}`,
    ),
  );
  return out.join('\n') + '\n';
}

function finalLabel(r: Report, c: ReturnType<typeof paint>): string {
  const label =
    r.result === 'BLOCKED'
      ? c.red('BLOCKED')
      : r.result === 'INCOMPLETE'
        ? c.cyan('INCOMPLETE')
        : r.result === 'WARNINGS'
          ? c.yellow('PASSED WITH WARNINGS')
          : c.green('PASSED');
  return label;
}

function renderFinding(
  f: Finding,
  c: ReturnType<typeof paint>,
  colorFor: (s: Status) => (s: string) => string,
): string[] {
  const lines = [
    `${colorFor(f.status)(`[${f.status}]`)} ${f.check}`,
    '',
    `Package: ${f.package}${f.version ? `@${f.version}` : ''}`,
  ];
  if (f.location) lines.push(`Location: ${f.location.file}:${f.location.line}:${f.location.column}`);
  lines.push('', 'Finding:', ...wrap(f.description, 78));
  if (f.evidence.length) {
    lines.push('', 'Evidence:');
    for (const e of f.evidence.slice(0, 8)) lines.push(`  - ${e.length > 200 ? `${e.slice(0, 197)}...` : e}`);
  }
  if (f.recommendation) lines.push('', 'Recommendation:', ...wrap(f.recommendation, 78));
  if (f.reference) lines.push('', c.dim(`Reference: ${f.reference}`));
  return lines;
}

function wrap(text: string, width: number): string[] {
  const out: string[] = [];
  for (const para of text.split('\n')) {
    let line = '';
    for (const word of para.split(/\s+/)) {
      if ((line + ' ' + word).trim().length > width && line) {
        out.push(line);
        line = word;
      } else line = (line + ' ' + word).trim();
    }
    out.push(line);
  }
  return out;
}

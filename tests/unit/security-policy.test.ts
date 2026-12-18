import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { cvss3BaseScore, severityFromScore, toAdvisory } from '../../src/security/vulnerability-checker.js';
import { OsvClient } from '../../src/security/osv-client.js';
import { scanVulnerabilities } from '../../src/core/checks-vuln.js';
import { applyPolicy, decide, EXIT, finalizePackages, summarize } from '../../src/policy/engine.js';
import { loadPolicy, DEFAULT_POLICY, PolicySchema } from '../../src/policy/thresholds.js';
import { makeFinding, type FindingInput } from '../../src/core/findings.js';
import { MockNpm } from '../helpers/mock-npm.js';
import { testContext, tmpDir } from '../helpers/ctx.js';

describe('CVSS v3 scoring', () => {
  it.each([
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10],
    ['CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', 7.8],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', 5.3],
    ['CVSS:3.0/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N', 1.6],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0],
  ])('%s -> %s', (v, score) => {
    expect(cvss3BaseScore(v)).toBe(score);
  });
  it('returns undefined for CVSS v4 or garbage', () => {
    expect(cvss3BaseScore('CVSS:4.0/AV:N/AC:L')).toBeUndefined();
    expect(cvss3BaseScore('nonsense')).toBeUndefined();
    expect(cvss3BaseScore('CVSS:3.1/AV:X')).toBeUndefined();
  });
  it('maps scores to severities', () => {
    expect([9.8, 7.5, 5, 2].map(severityFromScore)).toEqual(['critical', 'high', 'moderate', 'low']);
  });
});

describe('advisory extraction', () => {
  it('extracts ids, CVE, fix, range, references', () => {
    const adv = toAdvisory(
      {
        id: 'GHSA-1',
        aliases: ['CVE-2024-1'],
        summary: 's',
        modified: 'm',
        database_specific: { severity: 'HIGH' },
        references: [{ url: 'https://r' }],
        affected: [
          {
            package: { name: 'p' },
            ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.2.3' }] }],
          },
        ],
      } as never,
      'p',
    );
    expect(adv).toMatchObject({
      id: 'GHSA-1',
      cve: 'CVE-2024-1',
      severity: 'high',
      fixedIn: '1.2.3',
      affectedRange: '>=1.0.0 <1.2.3',
      references: ['https://r'],
    });
    expect(adv.url).toBe('https://osv.dev/vulnerability/GHSA-1');
  });
  it('handles missing severity and fixed versions', () => {
    const adv = toAdvisory({ id: 'X', details: 'first line\nsecond' } as never, 'p');
    expect(adv).toMatchObject({ severity: 'unknown', summary: 'first line' });
    expect(adv.fixedIn).toBeUndefined();
  });
  it('derives severity from CVSS vectors when no label exists', () => {
    expect(
      toAdvisory(
        {
          id: 'X',
          severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
        } as never,
        'p',
      ).severity,
    ).toBe('critical');
  });
});

describe('OSV client + vulnerability scan', () => {
  const setup = () => {
    const npm = new MockNpm();
    npm.addVuln('a', '1.0.0', { id: 'GHSA-low', severityLabel: 'LOW', fixed: '1.0.1' });
    npm.addVuln('b', '1.0.0', { id: 'GHSA-mod', severityLabel: 'MODERATE' });
    npm.addVuln('c', '1.0.0', { id: 'GHSA-high', severityLabel: 'HIGH', fixed: '1.1.0' });
    npm.addVuln('d', '1.0.0', {
      id: 'GHSA-crit',
      cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      aliases: ['CVE-2025-1'],
      fixed: '2.0.0',
    });
    npm
      .addVuln('e', '1.0.0', { id: 'GHSA-e1', severityLabel: 'LOW' })
      .addVuln('e', '1.0.0', { id: 'GHSA-e2', severityLabel: 'MODERATE' });
    npm.addVuln('f', '1.0.0', { id: 'GHSA-nosev', noSeverity: true });
    return npm;
  };
  const targets = ['a', 'b', 'c', 'd', 'e', 'f', 'clean'].map((name) => ({
    name,
    version: '1.0.0',
    direct: true,
  }));

  it('keeps batch results aligned with the query order', async () => {
    const ctx = testContext(setup());
    const r = await new OsvClient(ctx.http).queryBatch(
      targets.map((t) => ({ name: t.name, version: t.version })),
    );
    expect(r.ids).toEqual([
      ['GHSA-low'],
      ['GHSA-mod'],
      ['GHSA-high'],
      ['GHSA-crit'],
      ['GHSA-e1', 'GHSA-e2'],
      ['GHSA-nosev'],
      [],
    ]);
  });
  it('classifies by default policy: only critical blocks', async () => {
    const res = await scanVulnerabilities(targets, testContext(setup()), 'proj');
    const st = Object.fromEntries(
      res.findings
        .filter((f) => f.rule === 'vuln.advisory')
        .map((f) => [f.description.split(':')[0]!.split(' ')[0]!, f.status]),
    );
    expect(st).toMatchObject({
      'GHSA-low': 'WARN',
      'GHSA-mod': 'WARN',
      'GHSA-high': 'WARN',
      'GHSA-crit': 'BLOCK',
      'GHSA-nosev': 'WARN',
    });
    const crit = res.findings.find((f) => f.description.startsWith('GHSA-crit'))!;
    expect(crit.description).toContain('CVE-2025-1');
    expect(crit.reference).toBe('https://osv.dev/vulnerability/GHSA-crit');
    expect(crit.evidence.join('\n')).toMatch(/fixed in: 2\.0\.0/);
    expect(res.findings.find((f) => f.rule === 'vuln.scan')!.description).toMatch(
      /does not prove a package is safe/,
    );
  });
  it('lists multiple advisories for one package and de-duplicates repeated targets', async () => {
    const res = await scanVulnerabilities([...targets, ...targets], testContext(setup()), 'proj');
    expect(res.findings.filter((f) => f.package === 'e' && f.rule === 'vuln.advisory')).toHaveLength(2);
    expect(res.packagesQueried).toBe(7);
  });
  it('honours vulnBlockSeverity and unknownSeverityVuln', async () => {
    const res = await scanVulnerabilities(
      targets,
      testContext(setup(), {}, { vulnBlockSeverity: 'high', unknownSeverityVuln: 'block' }),
      'proj',
    );
    const blocked = res.findings
      .filter((f) => f.status === 'BLOCK')
      .map((f) => f.package)
      .sort();
    expect(blocked).toEqual(['c', 'd', 'f']);
  });
  it('reports "no advisories" explicitly for clean packages', async () => {
    const res = await scanVulnerabilities(
      [{ name: 'clean', version: '1.0.0', direct: true }],
      testContext(setup()),
      'clean',
    );
    expect(res.findings).toHaveLength(1);
    expect(res.findings[0]).toMatchObject({ rule: 'vuln.scan', status: 'PASS' });
  });
  it('suppresses ignored advisories but still lists them', async () => {
    const res = await scanVulnerabilities(
      targets,
      testContext(setup(), {}, { ignoreAdvisories: ['CVE-2025-1'] }),
      'proj',
    );
    expect(res.findings.find((f) => f.description.startsWith('GHSA-crit'))).toMatchObject({
      status: 'PASS',
      suppressed: true,
    });
  });
  it.each([
    [429, 'HTTP 429'],
    [500, 'HTTP 500'],
    [503, 'HTTP 503'],
  ])('never reports a clean scan when OSV answers %i', async (code) => {
    const npm = setup();
    npm.osvDown = code;
    const res = await scanVulnerabilities(targets, testContext(npm), 'proj');
    expect(res.findings).toHaveLength(1);
    expect(res.findings[0]).toMatchObject({
      rule: 'service.unavailable',
      status: 'UNKNOWN',
      incomplete: true,
    });
  });
  it('treats an invalid OSV payload as UNKNOWN, not clean', async () => {
    const npm = setup();
    npm.osvBadShape = true;
    const res = await scanVulnerabilities(targets, testContext(npm), 'proj');
    expect(res.findings[0]).toMatchObject({ status: 'UNKNOWN', incomplete: true });
  });
  it('handles an empty target list without network access', async () => {
    const npm = setup();
    const res = await scanVulnerabilities([], testContext(npm), 'proj');
    expect(res.findings).toEqual([]);
    expect(npm.calls).toHaveLength(0);
  });
  it('reports offline cache misses as UNKNOWN', async () => {
    const res = await scanVulnerabilities(targets, testContext(setup(), { offline: true }), 'proj');
    expect(res.findings[0]).toMatchObject({ rule: 'service.offline-miss', status: 'UNKNOWN' });
  });
});

const f = (over: Partial<FindingInput> & { status: FindingInput['status'] }) =>
  makeFinding({
    rule: 'x.rule',
    check: 'c',
    severity: 'medium',
    package: 'p',
    version: '1.0.0',
    description: 'd',
    source: 's',
    ...over,
  });

describe('policy engine', () => {
  it('decides on each status mix', () => {
    expect(decide([f({ status: 'PASS' })], 'block', false)).toEqual({ result: 'PASSED', exitCode: 0 });
    expect(decide([f({ status: 'WARN' })], 'block', false)).toEqual({ result: 'WARNINGS', exitCode: 0 });
    expect(decide([f({ status: 'UNKNOWN' })], 'block', false)).toEqual({ result: 'INCOMPLETE', exitCode: 0 });
    expect(decide([f({ status: 'SKIPPED' })], 'block', false)).toEqual({ result: 'PASSED', exitCode: 0 });
    expect(decide([f({ status: 'BLOCK' })], 'block', false)).toEqual({ result: 'BLOCKED', exitCode: 1 });
    expect(
      decide([f({ status: 'BLOCK' }), f({ status: 'BLOCK' }), f({ status: 'WARN' })], 'block', false)
        .exitCode,
    ).toBe(1);
    expect(decide([], 'block', false)).toEqual({ result: 'PASSED', exitCode: 0 });
  });
  it('--fail-on thresholds', () => {
    expect(decide([f({ status: 'WARN' })], 'warn', false).exitCode).toBe(1);
    expect(decide([f({ status: 'UNKNOWN' })], 'warn', false).exitCode).toBe(0);
    expect(decide([f({ status: 'UNKNOWN' })], 'unknown', false).exitCode).toBe(1);
    expect(decide([f({ status: 'PASS' })], 'unknown', false).exitCode).toBe(0);
  });
  it('service outages exit 3 (unless offline was requested), blockers still win', () => {
    const outage = f({ status: 'UNKNOWN', incomplete: true });
    expect(decide([outage], 'block', false)).toEqual({ result: 'INCOMPLETE', exitCode: EXIT.INCOMPLETE });
    expect(decide([outage], 'block', true).exitCode).toBe(0);
    expect(decide([outage, f({ status: 'BLOCK' })], 'block', false).exitCode).toBe(1);
  });
  it('never converts UNKNOWN into PASS and ignores suppressed blockers', () => {
    expect(decide([f({ status: 'UNKNOWN' })], 'block', false).result).not.toBe('PASSED');
    expect({ ...f({ status: 'BLOCK' }), suppressed: true }).toBeTruthy();
    expect(decide([{ ...f({ status: 'BLOCK' }), suppressed: true }], 'block', false).exitCode).toBe(0);
  });
  it('policy overrides apply but immutable rules cannot be weakened', () => {
    const policy = PolicySchema.parse({
      lifecycleScripts: 'info',
      undeclaredImport: 'block',
      typosquat: 'info',
    });
    const out = applyPolicy(
      [
        f({ status: 'WARN', rule: 'scripts.lifecycle' }),
        f({ status: 'WARN', rule: 'import.undeclared' }),
        f({ status: 'WARN', rule: 'identity.typosquat' }),
        f({ status: 'BLOCK', rule: 'integrity.mismatch' }),
        f({ status: 'BLOCK', rule: 'package.not-found' }),
      ],
      policy,
    );
    expect(out.map((x) => x.status)).toEqual(['PASS', 'BLOCK', 'PASS', 'BLOCK', 'BLOCK']);
    const weak = applyPolicy(
      [f({ status: 'BLOCK', rule: 'integrity.mismatch' })],
      PolicySchema.parse({ allowScripts: ['p'], lifecycleScripts: 'info' }),
    );
    expect(weak[0]!.status).toBe('BLOCK');
  });
  it('allowScripts downgrades only that package and marks suspicious ones suppressed', () => {
    const policy = PolicySchema.parse({ allowScripts: ['p'] });
    const out = applyPolicy(
      [
        f({ status: 'WARN', rule: 'scripts.lifecycle' }),
        f({ status: 'WARN', rule: 'scripts.lifecycle', package: 'q' }),
        f({ status: 'WARN', rule: 'scripts.suspicious' }),
      ],
      policy,
    );
    expect(out.map((x) => x.status)).toEqual(['PASS', 'WARN', 'PASS']);
    expect(out[2]!.suppressed).toBe(true);
  });
  it('finalizes package status as the worst finding and summarises counts', () => {
    const findings = [f({ status: 'PASS' }), f({ status: 'WARN' }), f({ status: 'BLOCK', package: 'q' })];
    const pkgs = finalizePackages(
      [
        { name: 'p', version: '1.0.0', direct: true, status: 'PASS' },
        { name: 'q', version: '1.0.0', direct: true, status: 'PASS' },
        { name: 'r', direct: true, status: 'PASS' },
      ],
      findings,
    );
    expect(pkgs.map((p) => p.status)).toEqual(['WARN', 'BLOCK', 'PASS']);
    expect(summarize(findings, pkgs).summary).toMatchObject({ WARN: 1, BLOCK: 1, PASS: 1 });
  });
  it('produces unique, stable finding ids with full metadata', () => {
    const a = f({ status: 'WARN', description: 'one' });
    const b = f({ status: 'WARN', description: 'two' });
    expect(a.id).not.toBe(b.id);
    expect(f({ status: 'WARN', description: 'one' }).id).toBe(a.id);
    expect(a).toMatchObject({ check: 'c', package: 'p', version: '1.0.0', source: 's' });
    expect(new Date(a.timestamp).toString()).not.toBe('Invalid Date');
  });
});

describe('policy file', () => {
  const write = (content: string) => {
    const d = tmpDir();
    fs.writeFileSync(path.join(d, '.depverifyrc.json'), content);
    return d;
  };
  it('defaults when absent', async () => {
    expect((await loadPolicy(tmpDir())).policy).toEqual(DEFAULT_POLICY);
  });
  it('loads valid settings', async () => {
    const { policy, file } = await loadPolicy(
      write('{"policy":{"vulnBlockSeverity":"high","allowScripts":["esbuild"]}}'),
    );
    expect(policy).toMatchObject({ vulnBlockSeverity: 'high', allowScripts: ['esbuild'] });
    expect(file).toBeTruthy();
  });
  it.each([
    '{not json',
    '{"policy":{"vulnBlockSeverity":"extreme"}}',
    '{"policy":{"unknownKey":1}}',
    '{"other":1}',
    '[]',
  ])('rejects invalid config %s with exit code 2', async (content) => {
    await expect(loadPolicy(write(content))).rejects.toMatchObject({ exitCode: 2, kind: 'config' });
  });
});

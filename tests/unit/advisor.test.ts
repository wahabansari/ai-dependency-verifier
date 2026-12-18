import { describe, expect, it } from 'vitest';
import { discoveryQueries, recommend } from '../../src/advisor/alternatives.js';
import { emptyVulns, scoreProfile } from '../../src/advisor/scoring.js';
import type { PackageProfile } from '../../src/advisor/types.js';
import { MockNpm } from '../helpers/mock-npm.js';
import { testContext } from '../helpers/ctx.js';

const daysAgo = (n: number): string => new Date(Date.now() - n * 86_400_000).toISOString();

function profile(over: Partial<PackageProfile> = {}): PackageProfile {
  return {
    name: 'x',
    version: '1.0.0',
    daysSinceLastRelease: 30,
    releasesLast12Months: 6,
    weeklyDownloads: 1_000_000,
    license: 'MIT',
    hasTypes: true,
    hasInstallScript: false,
    vulns: emptyVulns(),
    missing: [],
    ...over,
  };
}

describe('scoreProfile', () => {
  it('gives a healthy, popular, typed package a high score', () => {
    expect(scoreProfile(profile()).total).toBeGreaterThan(80);
  });
  it('lowers the score for stale packages', () => {
    const fresh = scoreProfile(profile()).total;
    const stale = scoreProfile(profile({ daysSinceLastRelease: 2000, releasesLast12Months: 0 })).total;
    expect(stale).toBeLessThan(fresh - 20);
  });
  it('penalises advisories by severity', () => {
    const v = { ...emptyVulns(), high: 1, total: 1 };
    const withHigh = scoreProfile(profile({ vulns: v }));
    expect(withHigh.parts.find((p) => p.label === 'Security')?.points).toBe(22);
  });
  it('caps deprecated packages at 10', () => {
    const s = scoreProfile(profile({ deprecated: 'use y' }));
    expect(s.total).toBeLessThanOrEqual(10);
    expect(s.capped).toMatch(/deprecated/);
  });
  it('caps packages with an unpatched critical advisory at 40', () => {
    expect(
      scoreProfile(profile({ vulns: { ...emptyVulns(), critical: 1, total: 1 } })).total,
    ).toBeLessThanOrEqual(40);
  });
  it('leaves out parts that could not be established instead of guessing', () => {
    const s = scoreProfile(profile({ missing: ['vulnerabilities'] }));
    expect(s.parts.map((p) => p.label)).not.toContain('Security');
  });
  it('uses project hints: types matter for TypeScript projects, node engines are compared', () => {
    const hints = { usesTypeScript: true, nodeRange: '>=18', declared: [] };
    const typed = scoreProfile(profile(), hints).parts.find((p) => p.label === 'Fit for your project')!;
    const untyped = scoreProfile(profile({ hasTypes: false }), hints).parts.find(
      (p) => p.label === 'Fit for your project',
    )!;
    expect(typed.points).toBeGreaterThan(untyped.points);
    const tooNew = scoreProfile(profile({ nodeEngine: '>=99' }), hints).parts.find(
      (p) => p.label === 'Fit for your project',
    )!;
    expect(tooNew.why).toMatch(/requires node/);
  });
});

describe('discoveryQueries', () => {
  it('prefers specific keywords and drops generic ones', () => {
    const q = discoveryQueries(
      'foo',
      ['javascript', 'http', 'client', 'foo-bar', 'NodeJS'],
      'An HTTP client for node',
    );
    expect(q[0]).toBe('keywords:http,client');
  });
  it('falls back to the description', () => {
    expect(discoveryQueries('foo', undefined, 'Parse and format dates quickly')[0]).toBe(
      'parse format dates quickly',
    );
  });
  it('returns nothing when there is nothing to search with', () => {
    expect(discoveryQueries('foo', [], undefined)).toEqual([]);
  });
});

describe('recommend (mock registry)', () => {
  function world(): MockNpm {
    const npm = new MockNpm();
    npm.add('old-http', {
      versions: {
        '1.0.0': {
          published: daysAgo(2500),
          deprecated: 'use new-http',
          pkg: { keywords: ['http', 'request'], license: 'MIT' },
        },
      },
    });
    npm.add('new-http', {
      versions: {
        '2.0.0': { published: daysAgo(10), pkg: { keywords: ['http'], license: 'MIT', types: 'index.d.ts' } },
      },
    });
    npm.add('meh-http', {
      versions: { '1.0.0': { published: daysAgo(1800), pkg: { keywords: ['http'], license: 'MIT' } } },
    });
    npm.add('dead-http', { versions: { '1.0.0': { published: daysAgo(20), deprecated: 'dead' } } });
    npm.downloads.set('new-http', 5_000_000);
    npm.downloads.set('old-http', 8_000_000);
    npm.downloads.set('meh-http', 20_000);
    npm.searchHits = ['old-http', 'old-http-plugin', 'dead-http', 'meh-http', 'new-http'];
    return npm;
  }

  it('recommends replacing a deprecated package with the healthiest alternative', async () => {
    const npm = world();
    const rec = await recommend(testContext(npm), 'old-http', '1.0.0', ['deprecated']);
    expect(rec?.verdict).toBe('REPLACE');
    expect(rec?.best).toBe('new-http');
    const names = rec!.alternatives.map((a) => a.profile.name);
    expect(names).toEqual(['new-http', 'meh-http']); // self, deprecated and name-prefixed plugins are excluded
    expect(rec!.alternatives[0]!.score.total).toBeGreaterThan(rec!.current.score.total);
    expect(rec!.caveats.join(' ')).toMatch(/NOT guaranteed/);
  });

  it('keeps a healthy package when alternatives are not clearly better', async () => {
    const npm = world();
    const rec = await recommend(testContext(npm), 'new-http', '2.0.0', []);
    expect(rec?.verdict).toBe('KEEP');
    expect(rec?.best).toBeUndefined();
  });

  it('suggests upgrading within the same package when the latest has fewer advisories', async () => {
    const npm = new MockNpm();
    npm.add('lib', {
      versions: {
        '1.0.0': { published: daysAgo(900), pkg: { keywords: ['thing'] } },
        '1.1.0': { published: daysAgo(10), pkg: { keywords: ['thing'] } },
      },
    });
    npm.addVuln('lib', '1.0.0', { id: 'GHSA-aaaa-bbbb-cccc', severityLabel: 'HIGH' });
    const rec = await recommend(testContext(npm), 'lib', '1.0.0', ['advisory']);
    expect(rec?.upgrade).toMatchObject({ from: '1.0.0', to: '1.1.0' });
    expect(rec?.summary).toMatch(/upgrade lib to 1\.1\.0/);
  });

  it('reports NO_ALTERNATIVES honestly', async () => {
    const npm = new MockNpm();
    npm.add('lonely', { versions: { '1.0.0': { published: daysAgo(5), pkg: { keywords: ['rare'] } } } });
    const rec = await recommend(testContext(npm), 'lonely', '1.0.0', []);
    expect(rec?.verdict).toBe('NO_ALTERNATIVES');
    expect(rec?.summary).toMatch(/does not prove/);
  });

  it('returns undefined for packages that do not exist', async () => {
    expect(await recommend(testContext(new MockNpm()), 'ghost', '1.0.0', [])).toBeUndefined();
  });

  it('marks unavailable facts instead of inventing them (OSV down)', async () => {
    const npm = world();
    npm.osvDown = 503;
    const rec = await recommend(testContext(npm), 'old-http', '1.0.0', []);
    expect(rec?.current.profile.missing).toContain('vulnerabilities');
    expect(rec?.current.score.parts.map((p) => p.label)).not.toContain('Security');
  });
});

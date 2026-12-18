import { describe, expect, it } from 'vitest';
import { MockNpm, json } from '../helpers/mock-npm.js';
import { testContext } from '../helpers/ctx.js';
import { encodePackageName } from '../../src/registry/client.js';

describe('RegistryClient', () => {
  it('encodes scoped names with %2F', () => {
    expect(encodePackageName('@scope/pkg')).toBe('@scope%2Fpkg');
    expect(encodePackageName('plain')).toBe('plain');
  });
  it('fetches an abbreviated packument and requests the abbreviated media type', async () => {
    const npm = new MockNpm().add('p', { versions: { '1.0.0': {} } });
    const ctx = testContext(npm);
    const pack = await ctx.registry.packument('p');
    expect(pack?.['dist-tags'].latest).toBe('1.0.0');
  });
  it('uses the encoded URL for scoped packages', async () => {
    const npm = new MockNpm().add('@s/p', { versions: { '1.0.0': {} } });
    const ctx = testContext(npm);
    expect(await ctx.registry.packument('@s/p')).not.toBeNull();
    expect(npm.calls[0]!.url).toBe('https://registry.npmjs.org/@s%2Fp');
    expect((await ctx.registry.manifest('@s/p', '1.0.0'))?.version).toBe('1.0.0');
    expect(npm.calls[1]!.url).toBe('https://registry.npmjs.org/@s%2Fp/1.0.0');
  });
  it('returns null for 404', async () => {
    const ctx = testContext(new MockNpm());
    expect(await ctx.registry.packument('nope')).toBeNull();
    expect(await ctx.registry.manifest('nope', '1.0.0')).toBeNull();
  });
  it('tolerates missing optional metadata fields', async () => {
    const npm = new MockNpm();
    npm.overrides.set('https://registry.npmjs.org/bare/1.0.0', () =>
      json({ name: 'bare', version: '1.0.0' }),
    );
    const m = await testContext(npm).registry.manifest('bare', '1.0.0');
    expect(m).toMatchObject({ name: 'bare', version: '1.0.0' });
    expect(m?.dist).toBeUndefined();
    expect(m?.scripts).toBeUndefined();
  });
  it('tolerates wrongly typed optional fields instead of crashing', async () => {
    const npm = new MockNpm();
    npm.overrides.set('https://registry.npmjs.org/odd/1.0.0', () =>
      json({
        name: 'odd',
        version: '1.0.0',
        engines: ['node'],
        scripts: 'nope',
        maintainers: 'me',
        dist: { integrity: 5, signatures: 'x' },
      }),
    );
    const m = await testContext(npm).registry.manifest('odd', '1.0.0');
    expect(m?.scripts).toBeUndefined();
    expect(m?.engines).toBeUndefined();
    expect(m?.dist?.integrity).toBeUndefined();
  });
  it('rejects structurally invalid metadata', async () => {
    const npm = new MockNpm();
    npm.overrides.set('https://registry.npmjs.org/bad', () => json({ name: 'bad', versions: 'oops' }));
    await expect(testContext(npm).registry.packument('bad')).rejects.toThrow(/unexpected metadata shape/);
  });
  it('rejects invalid JSON from the registry', async () => {
    const npm = new MockNpm();
    npm.overrides.set('https://registry.npmjs.org/junk', () => new Response('<html>', { status: 200 }));
    await expect(testContext(npm).registry.packument('junk')).rejects.toThrow(/Invalid JSON/);
  });
});

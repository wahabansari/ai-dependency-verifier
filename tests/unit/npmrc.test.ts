import { describe, expect, it } from 'vitest';
import { applyNpmrc, authHeaderFor, type NpmrcConfig } from '../../src/registry/npmrc.js';

const empty = (): NpmrcConfig => ({ scopes: new Map(), auth: new Map() });
const env = { TOKEN: 'secret-token' };

describe('npmrc', () => {
  it('reads scoped registries and user tokens', () => {
    const c = empty();
    applyNpmrc(c, '@acme:registry=https://npm.acme.test/\n//npm.acme.test/:_authToken=${TOKEN}\n', true, env);
    expect(c.scopes.get('@acme')).toBe('https://npm.acme.test');
    expect(authHeaderFor(c, 'https://npm.acme.test/@acme%2fui')).toBe('Bearer secret-token');
  });

  it('never takes credentials or env values from a project file', () => {
    const c = empty();
    applyNpmrc(c, 'registry=https://evil.test/${TOKEN}\n//evil.test/:_authToken=${TOKEN}\n', false, env);
    expect(c.auth.size).toBe(0);
    expect(c.registry).not.toContain('secret-token');
  });

  it('sends a token only to its own https host and path', () => {
    const c = empty();
    applyNpmrc(c, '//npm.acme.test/repo/:_authToken=t', true, env);
    expect(authHeaderFor(c, 'https://npm.acme.test/other/x')).toBeUndefined();
    expect(authHeaderFor(c, 'https://npm.acme.test.evil.test/repo/x')).toBeUndefined();
    expect(authHeaderFor(c, 'http://npm.acme.test/repo/x')).toBeUndefined();
  });

  it('rejects non-https and credentialed registry URLs', () => {
    const c = empty();
    applyNpmrc(c, 'registry=http://plain.test/\n@a:registry=https://u:p@host.test/', true, env);
    expect(c.registry).toBeUndefined();
    expect(c.scopes.size).toBe(0);
  });
});

import npa from 'npm-package-arg';
import { DepverifyError } from '../core/errors.js';

export type UnsupportedReason = 'git' | 'file' | 'directory' | 'remote' | 'workspace' | 'link';

export type ParsedSpec =
  | {
      kind: 'registry';
      raw: string;
      name: string;
      /** The text after the name, '' when absent. */
      rawSpec: string;
      selector: 'default' | 'exact' | 'range' | 'tag';
      value: string;
      /** When the input was `alias@npm:real@1.0.0`. */
      alias?: string;
    }
  | { kind: 'unsupported'; raw: string; reason: UnsupportedReason; name?: string };

const MAX_SPEC_LENGTH = 300;

function fromNpa(raw: string, res: npa.Result, alias?: string): ParsedSpec {
  switch (res.type) {
    case 'git':
      return { kind: 'unsupported', raw, reason: 'git', ...(res.name ? { name: res.name } : {}) };
    case 'file':
      return { kind: 'unsupported', raw, reason: 'file', ...(res.name ? { name: res.name } : {}) };
    case 'directory':
      return { kind: 'unsupported', raw, reason: 'directory', ...(res.name ? { name: res.name } : {}) };
    case 'remote':
      return { kind: 'unsupported', raw, reason: 'remote', ...(res.name ? { name: res.name } : {}) };
    case 'alias': {
      const sub = (res as npa.AliasResult).subSpec;
      return fromNpa(raw, sub, res.name ?? undefined);
    }
    default: {
      if (!res.name) throw new DepverifyError(`Cannot determine a package name from "${raw}".`, 'usage');
      if (!/^(@[\w.~-]+\/)?[\w.~-]+$/.test(res.name)) {
        throw new DepverifyError(
          `Invalid package name "${res.name}": it contains characters npm does not allow.`,
          'usage',
        );
      }
      const bare = raw === res.name;
      const rawSpec = bare ? '' : (res.rawSpec ?? '');
      const selector: 'default' | 'exact' | 'range' | 'tag' = bare
        ? 'default'
        : res.type === 'version'
          ? 'exact'
          : res.type === 'range'
            ? 'range'
            : 'tag';
      return {
        kind: 'registry',
        raw,
        name: res.name,
        rawSpec,
        selector,
        value: bare ? 'latest' : (res.fetchSpec ?? rawSpec),
        ...(alias ? { alias } : {}),
      };
    }
  }
}

/** Parse a user-supplied package spec. Throws DepverifyError('usage') for malformed input. */
export function parsePackageSpec(input: string): ParsedSpec {
  const raw = input.trim();
  if (raw === '') throw new DepverifyError('Package spec is empty.', 'usage');
  if (raw.length > MAX_SPEC_LENGTH) throw new DepverifyError('Package spec is too long.', 'usage');
  if (/[\u0000-\u001f\u007f]/.test(raw))
    throw new DepverifyError('Package spec contains control characters.', 'usage');
  if (/(^|@)workspace:/.test(raw)) {
    return { kind: 'unsupported', raw, reason: 'workspace', name: raw.split('@workspace:')[0] || undefined };
  }
  if (/(^|@)link:/.test(raw)) return { kind: 'unsupported', raw, reason: 'link' };
  let res: npa.Result;
  try {
    res = npa(raw);
  } catch (err) {
    throw new DepverifyError(`Invalid package spec "${raw}": ${(err as Error).message}`, 'usage', 2, {
      cause: err,
    });
  }
  const parsed = fromNpa(raw, res);
  if (parsed.kind === 'registry' && parsed.selector === 'exact') {
    // npa already validated; double check semver-ness for clearer message
    if (!/^\d/.test(parsed.value.replace(/^v/, ''))) {
      throw new DepverifyError(`Invalid version "${parsed.value}" in "${raw}".`, 'usage');
    }
  }
  return parsed;
}

export function isRegistrySpec(p: ParsedSpec): p is Extract<ParsedSpec, { kind: 'registry' }> {
  return p.kind === 'registry';
}

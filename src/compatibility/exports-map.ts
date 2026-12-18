/** Node.js package `exports` resolution (static; no code is loaded). */

export type ExportsResult =
  { found: true; targets: string[] } | { found: false; reason: 'no-subpath' | 'blocked' | 'no-condition' };

const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

export function normalizeExports(exp: unknown): Record<string, unknown> {
  if (isObj(exp)) {
    const keys = Object.keys(exp);
    if (keys.length > 0 && keys.every((k) => k.startsWith('.'))) return exp;
  }
  return { '.': exp };
}

type Target = { kind: 'ok'; paths: string[] } | { kind: 'blocked' } | { kind: 'none' };

function resolveTarget(target: unknown, conditions: readonly string[], star?: string): Target {
  if (typeof target === 'string') {
    return { kind: 'ok', paths: [star !== undefined ? target.replaceAll('*', star) : target] };
  }
  if (target === null) return { kind: 'blocked' };
  if (Array.isArray(target)) {
    for (const t of target) {
      const r = resolveTarget(t, conditions, star);
      if (r.kind !== 'none') return r;
    }
    return { kind: 'none' };
  }
  if (isObj(target)) {
    for (const [key, value] of Object.entries(target)) {
      if (key === 'default' || conditions.includes(key)) {
        const r = resolveTarget(value, conditions, star);
        if (r.kind !== 'none') return r;
      }
    }
    return { kind: 'none' };
  }
  return { kind: 'none' };
}

function matchPattern(key: string, subpath: string): string | undefined {
  const star = key.indexOf('*');
  if (star === -1 || key.indexOf('*', star + 1) !== -1) return undefined;
  const prefix = key.slice(0, star);
  const suffix = key.slice(star + 1);
  if (
    subpath.length >= key.length - 1 &&
    subpath.startsWith(prefix) &&
    subpath.endsWith(suffix) &&
    subpath !== prefix
  ) {
    return subpath.slice(prefix.length, subpath.length - suffix.length);
  }
  return undefined;
}

/** `subpath` is "." or "./x/y". */
export function resolveExports(exp: unknown, subpath: string, conditions: readonly string[]): ExportsResult {
  const map = normalizeExports(exp);
  if (Object.prototype.hasOwnProperty.call(map, subpath) && !subpath.includes('*')) {
    const r = resolveTarget(map[subpath], conditions);
    if (r.kind === 'ok') return { found: true, targets: r.paths };
    return { found: false, reason: r.kind === 'blocked' ? 'blocked' : 'no-condition' };
  }
  let best: { key: string; star: string } | undefined;
  for (const key of Object.keys(map)) {
    const star = matchPattern(key, subpath);
    if (star === undefined) continue;
    const better =
      !best ||
      key.indexOf('*') > best.key.indexOf('*') ||
      (key.indexOf('*') === best.key.indexOf('*') && key.length > best.key.length);
    if (better) best = { key, star };
  }
  if (best) {
    const r = resolveTarget(map[best.key], conditions, best.star);
    if (r.kind === 'ok') return { found: true, targets: r.paths };
    return { found: false, reason: r.kind === 'blocked' ? 'blocked' : 'no-condition' };
  }
  return { found: false, reason: 'no-subpath' };
}

export function listExportKeys(exp: unknown): string[] {
  return Object.keys(normalizeExports(exp));
}

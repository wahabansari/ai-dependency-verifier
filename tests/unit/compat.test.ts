import { describe, expect, it } from 'vitest';
import { checkImport, type CompatCheck } from '../../src/compatibility/api-checker.js';
import type { PackageSnapshot } from '../../src/compatibility/import-resolver.js';
import { resolveExports } from '../../src/compatibility/exports-map.js';
import { extractImports } from '../../src/parser/imports.js';

function pkg(
  name: string,
  version: string,
  pkgJson: Record<string, unknown>,
  files: Record<string, string>,
): PackageSnapshot {
  const all = { 'package.json': JSON.stringify({ name, version, ...pkgJson }), ...files };
  return {
    name,
    version,
    pkg: { name, version, ...pkgJson },
    files: new Map(Object.entries(all)),
    fileList: new Set(Object.keys(all)),
  };
}
const check = (snap: PackageSnapshot, code: string): CompatCheck[] =>
  extractImports(code, 'x.ts').flatMap((r) => checkImport(r, snap));
const statuses = (c: CompatCheck[]) => c.map((x) => `${x.symbol}:${x.status}`);

const typed = pkg(
  'typed',
  '1.0.0',
  { main: 'dist/index.js', types: 'dist/index.d.ts' },
  {
    'dist/index.js':
      'export const createClient = () => 1; export default function main() {}; export * from "./util.js";',
    'dist/util.js': 'export const helper = 1;',
    'dist/index.d.ts':
      'export declare const createClient: () => number; export interface Options { a: string } export type Id = string; declare function main(): void; export default main; export * from "./util.js";',
    'dist/util.d.ts': 'export declare const helper: number;',
  },
);

describe('API compatibility: declarations + runtime', () => {
  it('COMPATIBLE for named, default and re-exported symbols', () => {
    expect(statuses(check(typed, 'import main, { createClient, helper } from "typed";'))).toEqual([
      'createClient:COMPATIBLE',
      'helper:COMPATIBLE',
      'default:COMPATIBLE',
    ]);
  });
  it('INCOMPATIBLE for a missing named export, with evidence', () => {
    const [c] = check(typed, 'import { createClients } from "typed";');
    expect(c).toMatchObject({ symbol: 'createClients', status: 'INCOMPATIBLE' });
    expect(c!.evidence.join(' ')).toMatch(/dist\/index\.d\.ts/);
    expect(c!.message).toMatch(/not exported/);
  });
  it('handles type-only imports against declarations', () => {
    expect(statuses(check(typed, 'import type { Options, Id } from "typed";'))).toEqual([
      'Options:COMPATIBLE',
      'Id:COMPATIBLE',
    ]);
    expect(statuses(check(typed, 'import type { Nope } from "typed";'))).toEqual(['Nope:INCOMPATIBLE']);
  });
  it('namespace and side-effect imports only check resolution', () => {
    expect(statuses(check(typed, 'import * as t from "typed"; import "typed";'))).toEqual([
      'null:COMPATIBLE',
      'null:COMPATIBLE',
    ]);
  });
  it('require() destructuring and dynamic import() symbols are checked', () => {
    expect(
      statuses(
        check(
          typed,
          'const { createClient, nope } = require("typed"); const { helper } = await import("typed");',
        ),
      ),
    ).toEqual(['createClient:COMPATIBLE', 'nope:INCOMPATIBLE', 'helper:COMPATIBLE']);
  });
  it('runtime export outranks missing declarations (do not assume types == runtime)', () => {
    const lag = pkg(
      'lag',
      '1.0.0',
      { main: 'i.js', types: 'i.d.ts' },
      { 'i.js': 'export const a = 1; export const b = 2;', 'i.d.ts': 'export declare const a: number;' },
    );
    const [c] = check(lag, 'import { b } from "lag";');
    expect(c).toMatchObject({ status: 'COMPATIBLE' });
    expect(c!.evidence.join(' ')).toMatch(/not found in bundled type declarations/);
  });
  it('UNKNOWN when an unresolved `export *` hides names', () => {
    const star = pkg(
      'star',
      '1.0.0',
      { types: 'i.d.ts', main: 'i.js' },
      {
        'i.d.ts': 'export * from "other-types"; export declare const a: number;',
        'i.js': 'module.exports = require("other");',
      },
    );
    expect(statuses(check(star, 'import { zzz } from "star";'))).toEqual(['zzz:UNKNOWN']);
  });
  it('different exports in different versions (renamed export)', () => {
    const v1 = pkg(
      'r',
      '1.0.0',
      { main: 'i.js', types: 'i.d.ts' },
      { 'i.js': 'export const oldName = 1;', 'i.d.ts': 'export declare const oldName: number;' },
    );
    const v2 = pkg(
      'r',
      '2.0.0',
      { main: 'i.js', types: 'i.d.ts' },
      { 'i.js': 'export const newName = 1;', 'i.d.ts': 'export declare const newName: number;' },
    );
    const code = 'import { oldName } from "r";';
    expect(statuses(check(v1, code))).toEqual(['oldName:COMPATIBLE']);
    expect(statuses(check(v2, code))).toEqual(['oldName:INCOMPATIBLE']);
  });
  it('`export =` modules: default import via interop, named via properties', () => {
    const eq = pkg(
      'eq',
      '1.0.0',
      { types: 'i.d.ts', main: 'i.js' },
      {
        'i.d.ts': 'declare function f(): void; declare namespace f { const extra: number } export = f;',
        'i.js': 'module.exports = function f(){}; module.exports.extra = 1;',
      },
    );
    expect(statuses(check(eq, 'import f, { extra, missing } from "eq";'))).toEqual([
      'extra:COMPATIBLE',
      'missing:INCOMPATIBLE',
      'default:COMPATIBLE',
    ]);
  });
});

describe('API compatibility: runtime-only packages', () => {
  const cjs = pkg(
    'cjs',
    '1.0.0',
    { main: 'index.js' },
    {
      'index.js':
        'exports.alpha = 1; module.exports.beta = 2; Object.defineProperty(exports, "gamma", { value: 3 });',
    },
  );
  it('finds CommonJS exports', () => {
    expect(statuses(check(cjs, 'const { alpha, beta, gamma } = require("cjs");'))).toEqual([
      'alpha:COMPATIBLE',
      'beta:COMPATIBLE',
      'gamma:COMPATIBLE',
    ]);
  });
  it('INCOMPATIBLE when the static analysis is complete and the name is absent', () => {
    expect(statuses(check(cjs, 'import { delta } from "cjs";'))).toEqual(['delta:INCOMPATIBLE']);
  });
  it('UNKNOWN for dynamic CommonJS exports', () => {
    const dyn = pkg(
      'dyn',
      '1.0.0',
      { main: 'i.js' },
      { 'i.js': 'const o = {}; for (const k of Object.keys(src)) o[k] = 1; module.exports = o;' },
    );
    expect(statuses(check(dyn, 'import { anything } from "dyn";'))).toEqual(['anything:UNKNOWN']);
  });
  it('follows module.exports = { a, b } and require re-exports', () => {
    const p = pkg(
      'obj',
      '1.0.0',
      { main: 'i.js' },
      { 'i.js': 'module.exports = { a: 1, b() {}, ...rest };' },
    );
    expect(statuses(check(p, 'import { a, zz } from "obj";'))).toEqual(['a:COMPATIBLE', 'zz:UNKNOWN']);
    const re = pkg(
      're',
      '1.0.0',
      { main: 'i.js' },
      { 'i.js': 'module.exports = require("./impl");', 'impl.js': 'exports.x = 1;' },
    );
    expect(statuses(check(re, 'import { x, y } from "re";'))).toEqual(['x:COMPATIBLE', 'y:INCOMPATIBLE']);
  });
  it('default import of a CommonJS module is fine', () => {
    expect(statuses(check(cjs, 'import cjsDefault from "cjs";'))).toEqual(['default:COMPATIBLE']);
  });
  it('default import of an ESM module without default is INCOMPATIBLE', () => {
    const esm = pkg('esm', '1.0.0', { main: 'i.js', type: 'module' }, { 'i.js': 'export const a = 1;' });
    expect(statuses(check(esm, 'import d from "esm";'))).toEqual(['default:INCOMPATIBLE']);
  });
});

describe('subpaths and conditional exports', () => {
  const withExports = pkg(
    'ex',
    '1.0.0',
    {
      exports: {
        '.': { types: './types/index.d.ts', import: './esm/index.mjs', require: './cjs/index.cjs' },
        './feature': { import: './esm/feature.mjs' },
        './utils/*': './lib/utils/*.js',
        './internal/*': null,
        './package.json': './package.json',
      },
    },
    {
      'types/index.d.ts': 'export declare const root: number;',
      'esm/index.mjs': 'export const root = 1;',
      'cjs/index.cjs': 'exports.root = 1;',
      'esm/feature.mjs': 'export const feat = 1;',
      'lib/utils/a.js': 'exports.a = 1;',
    },
  );
  it('resolves the root and conditional targets', () => {
    expect(
      statuses(check(withExports, 'import { root } from "ex"; const { root: r } = require("ex");')),
    ).toEqual(['root:COMPATIBLE', 'root:COMPATIBLE']);
  });
  it('resolves subpath exports and wildcard patterns', () => {
    expect(
      statuses(check(withExports, 'import { feat } from "ex/feature"; import * as a from "ex/utils/a";')),
    ).toEqual(['feat:COMPATIBLE', 'null:COMPATIBLE']);
  });
  it('INCOMPATIBLE for a subpath that is not exported (even though the file may exist)', () => {
    const [c] = check(withExports, 'import x from "ex/lib/utils/a.js";');
    expect(c).toMatchObject({ status: 'INCOMPATIBLE', symbol: null });
    expect(c!.message).toMatch(/not exported/);
  });
  it('INCOMPATIBLE for blocked (null) patterns', () => {
    expect(statuses(check(withExports, 'import "ex/internal/secret";'))).toEqual(['null:INCOMPATIBLE']);
  });
  it('UNKNOWN when require() targets an ESM-only subpath', () => {
    const [c] = check(withExports, 'const f = require("ex/feature");');
    expect(c).toMatchObject({ status: 'UNKNOWN' });
    expect(c!.message).toMatch(/ESM/);
  });
  it('INCOMPATIBLE for a missing subpath in packages without an exports map', () => {
    const plain = pkg(
      'plain',
      '1.0.0',
      { main: 'index.js' },
      { 'index.js': 'exports.a=1', 'lib/x.js': 'exports.x=1' },
    );
    expect(statuses(check(plain, 'import "plain/lib/x"; import "plain/lib/missing";'))).toEqual([
      'null:COMPATIBLE',
      'null:INCOMPATIBLE',
    ]);
  });
  it('UNKNOWN when the export target file is not in the tarball', () => {
    const gen = pkg('gen', '1.0.0', { exports: './generated.js' }, {});
    expect(statuses(check(gen, 'import "gen";'))).toEqual(['null:UNKNOWN']);
  });
  it('honours typesVersions for subpath declarations', () => {
    const tv = pkg(
      'tv',
      '1.0.0',
      { main: 'index.js', typesVersions: { '*': { sub: ['ts/sub.d.ts'] } } },
      {
        'index.js': 'exports.a=1',
        'sub.js': 'exports.s=1',
        'ts/sub.d.ts': 'export declare const s: number; export declare const t: number;',
      },
    );
    expect(statuses(check(tv, 'import { s, t } from "tv/sub";'))).toEqual(['s:COMPATIBLE', 't:COMPATIBLE']);
  });
  it('ignores relative imports and builtins (no checks produced)', () => {
    expect(check(withExports, 'import "./local"; import "node:fs"; import "path";')).toEqual([]);
  });
});

describe('resolveExports', () => {
  it('prefers the longest matching pattern', () => {
    const exp = { './a/*': './x/*.js', './a/b/*': './y/*.js' };
    expect(resolveExports(exp, './a/b/c', ['default'])).toEqual({ found: true, targets: ['./y/c.js'] });
  });
  it('supports string/array/sugar forms', () => {
    expect(resolveExports('./i.js', '.', [])).toEqual({ found: true, targets: ['./i.js'] });
    expect(resolveExports({ import: './m.js', default: './d.js' }, '.', ['import'])).toEqual({
      found: true,
      targets: ['./m.js'],
    });
    expect(resolveExports(['./a.js', './b.js'], '.', [])).toEqual({ found: true, targets: ['./a.js'] });
  });
  it('reports no-subpath and no-condition', () => {
    expect(resolveExports({ '.': './i.js' }, './x', [])).toEqual({ found: false, reason: 'no-subpath' });
    expect(resolveExports({ '.': { import: './i.js' } }, '.', ['require'])).toEqual({
      found: false,
      reason: 'no-condition',
    });
  });
});

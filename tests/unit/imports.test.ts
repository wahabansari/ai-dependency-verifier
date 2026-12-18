import { describe, expect, it } from 'vitest';
import { extractImports, splitSpecifier, isBuiltin } from '../../src/parser/imports.js';

const refs = (src: string, file = 'a.ts') => extractImports(src, file);

describe('extractImports', () => {
  it('finds every import form with locations', () => {
    const r = refs(`import React from "react";
import { useState, type Dispatch as D } from "react";
import * as ns from "some-package";
import type { SomeType } from "some-package";
import "side-effect-pkg";
export { x } from "re-exp";
export * from "star-pkg";
const a = require("cjs-pkg");
const { b, c: d } = require("destructured");
const e = await import("dyn-pkg");
import fs = require("eq-require");
type T = import("type-import").Foo;`);
    const by = (s: string) => r.find((x) => x.specifier === s)!;
    expect(by('react')).toMatchObject({ kind: 'import', hasDefault: true, line: 1, column: 1 });
    expect(r.filter((x) => x.specifier === 'react')[1]!.named).toEqual(['useState', 'Dispatch']);
    expect(by('some-package').kind).toBe('namespace');
    expect(r.filter((x) => x.specifier === 'some-package')[1]).toMatchObject({
      kind: 'import-type',
      typeOnly: true,
      named: ['SomeType'],
    });
    expect(by('side-effect-pkg').kind).toBe('side-effect');
    expect(by('re-exp')).toMatchObject({ kind: 'export-from', named: ['x'] });
    expect(by('star-pkg').kind).toBe('export-from');
    expect(by('cjs-pkg').kind).toBe('require');
    expect(by('destructured').destructured).toEqual(['b', 'c']);
    expect(by('dyn-pkg')).toMatchObject({ kind: 'dynamic-import', line: 10 });
    expect(by('eq-require').kind).toBe('require');
    expect(by('type-import').typeOnly).toBe(true);
  });
  it('reports non-literal dynamic imports and requires as null specifiers', () => {
    const r = refs('const m = await import(name); const x = require(`./p/${v}`);');
    expect(r.map((x) => x.specifier)).toEqual([null, null]);
  });
  it('parses JS, JSX, TSX, MJS and CJS sources', () => {
    expect(refs('import a from "x"; const el = <div/>;', 'f.jsx')).toHaveLength(1);
    expect(refs('import a from "x"; const el = <div<string>/>;', 'f.tsx').length).toBeGreaterThan(0);
    expect(refs('import a from "x"', 'f.mjs')).toHaveLength(1);
    expect(refs('const a = require("x")', 'f.cjs')).toHaveLength(1);
  });
  it('survives syntax errors and unsupported syntax without throwing', () => {
    expect(() => refs('import { from "x"; const = ;;; @@@')).not.toThrow();
    expect(() => refs('\u0000\u0001garbage')).not.toThrow();
  });
});

describe('splitSpecifier', () => {
  it.each([
    ['react', 'react', '.'],
    ['lodash/fp/map', 'lodash', './fp/map'],
    ['@scope/pkg', '@scope/pkg', '.'],
    ['@scope/pkg/sub/deep', '@scope/pkg', './sub/deep'],
  ])('splits %s', (spec, name, subpath) => {
    expect(splitSpecifier(spec)).toEqual({ name, subpath });
  });
  it.each([
    './rel',
    '../up',
    '/abs',
    'C:\\x',
    'node:fs',
    'fs',
    'path',
    '#internal',
    'https://x.y/z',
    '@scope',
    '',
  ])('ignores %j (relative/builtin/invalid)', (spec) => {
    expect(splitSpecifier(spec)).toBeUndefined();
  });
  it('knows builtins', () => {
    expect(isBuiltin('fs/promises')).toBe(true);
    expect(isBuiltin('node:test')).toBe(true);
    expect(isBuiltin('express')).toBe(false);
  });
});

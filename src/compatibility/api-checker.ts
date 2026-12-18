import type { ImportRef } from '../parser/imports.js';
import { splitSpecifier } from '../parser/imports.js';
import { analyzeDeclarations, type DeclarationAnalysis } from './declarations.js';
import { resolveTargets, type PackageSnapshot, type TargetResolution } from './import-resolver.js';
import { analyzeJsExports, type JsExportAnalysis } from './js-exports.js';

export type Compat = 'COMPATIBLE' | 'INCOMPATIBLE' | 'UNKNOWN';

export interface CompatCheck {
  /** Imported symbol, or null for a subpath/side-effect check. */
  symbol: string | null;
  status: Compat;
  message: string;
  evidence: string[];
  ref: ImportRef;
}

function symbolsOf(ref: ImportRef): string[] {
  const out = new Set<string>([...ref.named, ...ref.destructured]);
  if (ref.hasDefault) out.add('default');
  return [...out];
}

export function checkImport(ref: ImportRef, snap: PackageSnapshot): CompatCheck[] {
  const split = ref.specifier ? splitSpecifier(ref.specifier) : undefined;
  if (!split) return [];
  const mode = ref.kind === 'require' ? 'require' : 'import';
  const res: TargetResolution = resolveTargets(snap, split.subpath, mode);
  const label = `${snap.name}@${snap.version}`;
  const spec = ref.specifier as string;

  if (res.status === 'missing-subpath') {
    return [{ symbol: null, status: 'INCOMPATIBLE', message: res.message, evidence: res.evidence, ref }];
  }
  if (res.status === 'unknown') {
    return [{ symbol: null, status: 'UNKNOWN', message: res.message, evidence: [], ref }];
  }
  const symbols = symbolsOf(ref);
  const base = [
    ...(res.runtimeFile ? [`runtime entry: ${res.runtimeFile}`] : []),
    ...(res.typesFile ? [`types entry: ${res.typesFile}`] : []),
    ...res.notes,
  ];
  if (res.requireOfEsmOnly) {
    return [
      {
        symbol: null,
        status: 'UNKNOWN',
        message: `"${spec}" only exposes an ESM entry; require() works only on Node >= 22.12 without top-level await.`,
        evidence: base,
        ref,
      },
    ];
  }
  if (symbols.length === 0) {
    return [
      { symbol: null, status: 'COMPATIBLE', message: `"${spec}" resolves in ${label}.`, evidence: base, ref },
    ];
  }

  let decl: DeclarationAnalysis | undefined;
  if (res.typesFile) {
    try {
      decl = analyzeDeclarations(res.typesFile, snap.files);
    } catch {
      decl = undefined;
    }
  }
  let js: JsExportAnalysis | undefined;
  if (res.runtimeFile && !ref.typeOnly) js = analyzeJsExports(res.runtimeFile, snap.files);

  return symbols.map((sym): CompatCheck => {
    const ev = [...base];
    const inTypes = decl?.names.get(sym);
    if (inTypes) {
      return {
        symbol: sym,
        status: 'COMPATIBLE',
        message: `"${sym}" is exported by "${spec}" in ${label}.`,
        evidence: [...ev, `declared at ${inTypes.file}:${inTypes.line}`],
        ref,
      };
    }
    const inJs = js?.names.get(sym);
    if (inJs) {
      return {
        symbol: sym,
        status: 'COMPATIBLE',
        message: `"${sym}" is exported at runtime by "${spec}" in ${label}.`,
        evidence: [
          ...ev,
          `runtime export at ${inJs.file}:${inJs.line}`,
          ...(decl ? ['note: not found in bundled type declarations'] : []),
        ],
        ref,
      };
    }
    if (sym === 'default' && (decl?.exportEquals || js?.format === 'cjs')) {
      return {
        symbol: sym,
        status: 'COMPATIBLE',
        message: `Default import of CommonJS-style module "${spec}" resolves through interop.`,
        evidence: ev,
        ref,
      };
    }
    if (decl) ev.push(`searched ${decl.names.size} exported name(s) in ${res.typesFile}`);
    if (js)
      ev.push(
        `searched ${js.names.size} runtime export(s) in ${res.runtimeFile}${js.complete ? '' : ' (analysis incomplete)'}`,
      );
    ev.push(...(decl?.notes ?? []), ...(js?.notes.slice(0, 3) ?? []));
    if (decl?.complete) {
      return {
        symbol: sym,
        status: 'INCOMPATIBLE',
        message: `"${sym}" is not exported by "${spec}" in ${label} (checked the package's own TypeScript declarations).`,
        evidence: ev,
        ref,
      };
    }
    if (js?.complete && js.names.size > 0 && !decl) {
      return {
        symbol: sym,
        status: 'INCOMPATIBLE',
        message: `"${sym}" is not exported by "${spec}" in ${label} (statically analysed runtime exports).`,
        evidence: ev,
        ref,
      };
    }
    return {
      symbol: sym,
      status: 'UNKNOWN',
      message: `Could not statically confirm whether "${sym}" is exported by "${spec}" in ${label}.`,
      evidence: ev,
      ref,
    };
  });
}

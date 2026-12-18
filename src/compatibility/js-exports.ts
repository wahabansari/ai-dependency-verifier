import ts from 'typescript';
import path from 'node:path/posix';

export interface JsExportAnalysis {
  names: Map<string, { file: string; line: number }>;
  /** False when dynamic/unresolvable export forms were seen: absence is then not proof. */
  complete: boolean;
  format: 'esm' | 'cjs' | 'unknown';
  notes: string[];
}

const MAX_DEPTH = 6;
const EXT_PROBES = ['', '.js', '.cjs', '.mjs', '/index.js', '/index.cjs', '/index.mjs'];

export function probeFile(
  files: ReadonlySet<string> | Map<string, unknown>,
  base: string,
): string | undefined {
  const has = (p: string): boolean =>
    files instanceof Map ? files.has(p) : (files as ReadonlySet<string>).has(p);
  const clean = path.normalize(base.replace(/^\.\//, ''));
  for (const ext of EXT_PROBES) if (has(clean + ext)) return clean + ext;
  return undefined;
}

function lineOf(sf: ts.SourceFile, node: ts.Node): number {
  return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}

const isIdent = (n: ts.Node, text: string): boolean => ts.isIdentifier(n) && n.text === text;
const isModuleExports = (n: ts.Node): boolean =>
  ts.isPropertyAccessExpression(n) && isIdent(n.expression, 'module') && n.name.text === 'exports';
const isExportsObj = (n: ts.Node): boolean => isIdent(n, 'exports') || isModuleExports(n);

function requireTarget(n: ts.Node): string | undefined {
  if (
    ts.isCallExpression(n) &&
    isIdent(n.expression, 'require') &&
    n.arguments[0] &&
    ts.isStringLiteralLike(n.arguments[0])
  ) {
    return n.arguments[0].text;
  }
  return undefined;
}

export function analyzeJsExports(
  entry: string,
  files: Map<string, string>,
  visited: Set<string> = new Set(),
  depth = 0,
): JsExportAnalysis {
  const result: JsExportAnalysis = { names: new Map(), complete: true, format: 'unknown', notes: [] };
  const text = files.get(entry);
  if (text === undefined || visited.has(entry) || depth > MAX_DEPTH) {
    result.complete = false;
    return result;
  }
  visited.add(entry);
  const sf = ts.createSourceFile(entry, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  const add = (name: string, node: ts.Node): void => {
    if (!result.names.has(name)) result.names.set(name, { file: entry, line: lineOf(sf, node) });
  };
  const fileSet = new Set(files.keys());

  const follow = (spec: string): JsExportAnalysis | undefined => {
    if (!spec.startsWith('.')) return undefined;
    const target = probeFile(fileSet, path.join(path.dirname(entry), spec));
    return target ? analyzeJsExports(target, files, visited, depth + 1) : undefined;
  };
  const merge = (sub: JsExportAnalysis | undefined, node: ts.Node, skipDefault: boolean): void => {
    if (!sub) {
      result.complete = false;
      result.notes.push(`re-export at ${entry}:${lineOf(sf, node)} could not be followed`);
      return;
    }
    for (const [n, loc] of sub.names)
      if (!(skipDefault && n === 'default') && !result.names.has(n)) result.names.set(n, loc);
    if (!sub.complete) result.complete = false;
  };

  let sawEsm = false;
  let sawCjs = false;
  const hasExport = (n: ts.Node): boolean =>
    !!(ts.canHaveModifiers(n) && ts.getModifiers(n)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));

  const visit = (node: ts.Node): void => {
    // ---- ESM ----
    if (ts.isExportDeclaration(node)) {
      sawEsm = true;
      if (node.exportClause && ts.isNamedExports(node.exportClause)) {
        for (const el of node.exportClause.elements) add(el.name.text, el);
      } else if (node.exportClause && ts.isNamespaceExport(node.exportClause)) {
        add(node.exportClause.name.text, node);
      } else if (node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier)) {
        merge(follow(node.moduleSpecifier.text), node, true);
      }
    } else if (ts.isExportAssignment(node)) {
      sawEsm = !node.isExportEquals || sawEsm;
      if (!node.isExportEquals) add('default', node);
    } else if (ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node)) {
      if (hasExport(node)) {
        sawEsm = true;
        const isDefault = ts.getModifiers(node)?.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword);
        if (isDefault) add('default', node);
        else if (node.name) add(node.name.text, node);
      }
    } else if (ts.isVariableStatement(node) && hasExport(node)) {
      sawEsm = true;
      for (const d of node.declarationList.declarations) {
        if (ts.isIdentifier(d.name)) add(d.name.text, d);
        else {
          result.complete = false;
          result.notes.push(`destructured export at ${entry}:${lineOf(sf, d)}`);
        }
      }
    }
    // ---- CommonJS ----
    else if (
      ts.isExpressionStatement(node) &&
      ts.isBinaryExpression(node.expression) &&
      node.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken
    ) {
      const { left, right } = node.expression;
      if (ts.isPropertyAccessExpression(left) && isExportsObj(left.expression)) {
        sawCjs = true;
        add(left.name.text, node);
      } else if (ts.isElementAccessExpression(left) && isExportsObj(left.expression)) {
        sawCjs = true;
        if (ts.isStringLiteralLike(left.argumentExpression)) add(left.argumentExpression.text, node);
        else result.complete = false;
      } else if (isModuleExports(left)) {
        sawCjs = true;
        if (ts.isObjectLiteralExpression(right)) {
          for (const p of right.properties) {
            if (
              ts.isShorthandPropertyAssignment(p) ||
              ts.isPropertyAssignment(p) ||
              ts.isMethodDeclaration(p)
            ) {
              const n = p.name;
              if (ts.isIdentifier(n) || ts.isStringLiteralLike(n)) add(n.text, p);
              else result.complete = false;
            } else {
              result.complete = false; // spread or accessor
            }
          }
        } else {
          const spec = requireTarget(right);
          if (spec) merge(follow(spec), node, false);
          else result.complete = false; // module.exports = fn / class / identifier / call
        }
      }
    } else if (ts.isCallExpression(node)) {
      const c = node.expression;
      // Object.defineProperty(exports, 'x', ...)
      if (
        ts.isPropertyAccessExpression(c) &&
        isIdent(c.expression, 'Object') &&
        c.name.text === 'defineProperty' &&
        node.arguments.length >= 2
      ) {
        const [target, key] = node.arguments;
        if (target && isExportsObj(target) && key && ts.isStringLiteralLike(key)) {
          sawCjs = true;
          if (key.text !== '__esModule') add(key.text, node);
        }
      }
      // tslib/TS helpers: __exportStar(require('./x'), exports), __export(require('./x'))
      if (ts.isIdentifier(c) && (c.text === '__exportStar' || c.text === '__export')) {
        sawCjs = true;
        const spec = node.arguments[0] ? requireTarget(node.arguments[0]) : undefined;
        if (spec) merge(follow(spec), node, true);
        else result.complete = false;
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);

  result.format = sawEsm ? 'esm' : sawCjs ? 'cjs' : 'unknown';
  if (!sawEsm && !sawCjs) {
    result.complete = false;
    result.notes.push('no recognisable export statements');
  }
  return result;
}

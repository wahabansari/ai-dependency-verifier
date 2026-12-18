import ts from 'typescript';
import { builtinModules } from 'node:module';

export type ImportKind =
  'import' | 'import-type' | 'side-effect' | 'namespace' | 'require' | 'dynamic-import' | 'export-from';

export interface ImportRef {
  /** Raw module specifier; null for dynamic imports with a non-literal argument. */
  specifier: string | null;
  kind: ImportKind;
  /** Named imports (original exported names). */
  named: string[];
  hasDefault: boolean;
  typeOnly: boolean;
  /** Names destructured from require()/await import(). */
  destructured: string[];
  file: string;
  line: number;
  column: number;
}

const BUILTINS = new Set(builtinModules.flatMap((m) => [m, `node:${m}`]));

export function isBuiltin(spec: string): boolean {
  return spec.startsWith('node:') || BUILTINS.has(spec);
}

export function isRelativeOrAbsolute(spec: string): boolean {
  return spec.startsWith('.') || spec.startsWith('/') || /^[a-zA-Z]:[\\/]/.test(spec) || spec.startsWith('#');
}

/** "@scope/pkg/sub/path" -> { name: "@scope/pkg", subpath: "./sub/path" } */
export function splitSpecifier(spec: string): { name: string; subpath: string } | undefined {
  if (!spec || isRelativeOrAbsolute(spec) || isBuiltin(spec) || /^[a-z][a-z0-9+.-]*:/i.test(spec))
    return undefined;
  const parts = spec.split('/');
  const nameLen = spec.startsWith('@') ? 2 : 1;
  if (parts.length < nameLen || parts.slice(0, nameLen).some((p) => !p)) return undefined;
  const name = parts.slice(0, nameLen).join('/');
  const rest = parts.slice(nameLen).join('/');
  return { name, subpath: rest ? `./${rest}` : '.' };
}

function scriptKind(file: string): ts.ScriptKind {
  const lower = file.toLowerCase();
  if (lower.endsWith('.tsx')) return ts.ScriptKind.TSX;
  if (lower.endsWith('.jsx')) return ts.ScriptKind.JSX;
  if (lower.endsWith('.ts') || lower.endsWith('.mts') || lower.endsWith('.cts')) return ts.ScriptKind.TS;
  return ts.ScriptKind.JS;
}

function posOf(sf: ts.SourceFile, node: ts.Node): { line: number; column: number } {
  const { line, character } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
  return { line: line + 1, column: character + 1 };
}

function literalText(node: ts.Node | undefined): string | null {
  if (node && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))) return node.text;
  return null;
}

function bindingNames(pattern: ts.BindingName): string[] {
  if (!ts.isObjectBindingPattern(pattern)) return [];
  return pattern.elements
    .map((el) => {
      const prop = el.propertyName;
      if (prop && (ts.isIdentifier(prop) || ts.isStringLiteral(prop))) return prop.text;
      return ts.isIdentifier(el.name) ? el.name.text : '';
    })
    .filter(Boolean);
}

/** Extract every import-like reference from source text. Never executes the code. */
export function extractImports(source: string, file: string): ImportRef[] {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, scriptKind(file));
  const refs: ImportRef[] = [];

  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node)) {
      const spec = literalText(node.moduleSpecifier);
      const clause = node.importClause;
      const named: string[] = [];
      let hasDefault = false;
      let kind: ImportKind = clause ? 'import' : 'side-effect';
      const typeOnly = clause?.isTypeOnly === true;
      if (clause) {
        if (clause.name) hasDefault = true;
        const nb = clause.namedBindings;
        if (nb && ts.isNamespaceImport(nb)) kind = 'namespace';
        if (nb && ts.isNamedImports(nb)) {
          for (const el of nb.elements) named.push((el.propertyName ?? el.name).text);
        }
        if (typeOnly) kind = 'import-type';
      }
      refs.push({
        specifier: spec,
        kind,
        named,
        hasDefault,
        typeOnly,
        destructured: [],
        file,
        ...posOf(sf, node),
      });
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier) {
      const named =
        node.exportClause && ts.isNamedExports(node.exportClause)
          ? node.exportClause.elements.map((e) => (e.propertyName ?? e.name).text)
          : [];
      refs.push({
        specifier: literalText(node.moduleSpecifier),
        kind: 'export-from',
        named,
        hasDefault: false,
        typeOnly: node.isTypeOnly,
        destructured: [],
        file,
        ...posOf(sf, node),
      });
    } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
      refs.push({
        specifier: literalText(node.moduleReference.expression),
        kind: 'require',
        named: [],
        hasDefault: false,
        typeOnly: node.isTypeOnly,
        destructured: [],
        file,
        ...posOf(sf, node),
      });
    } else if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const isRequire = ts.isIdentifier(callee) && callee.text === 'require';
      const isDynamic = callee.kind === ts.SyntaxKind.ImportKeyword;
      if ((isRequire || isDynamic) && node.arguments.length >= 1) {
        let destructured: string[] = [];
        let p: ts.Node = node.parent;
        if (ts.isAwaitExpression(p)) p = p.parent;
        if (ts.isVariableDeclaration(p)) destructured = bindingNames(p.name);
        refs.push({
          specifier: literalText(node.arguments[0]),
          kind: isRequire ? 'require' : 'dynamic-import',
          named: [],
          hasDefault: false,
          typeOnly: false,
          destructured,
          file,
          ...posOf(sf, node),
        });
      }
    } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument)) {
      refs.push({
        specifier: literalText(node.argument.literal),
        kind: 'import-type',
        named: [],
        hasDefault: false,
        typeOnly: true,
        destructured: [],
        file,
        ...posOf(sf, node),
      });
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return refs;
}

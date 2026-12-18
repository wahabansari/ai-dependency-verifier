import ts from 'typescript';

export interface DeclarationAnalysis {
  names: Map<string, { file: string; line: number }>;
  complete: boolean;
  /** Module uses `export =` (CommonJS-style); default import works via interop. */
  exportEquals: boolean;
  notes: string[];
}

const ROOT = '/__pkg__/';
const LIB = '/__lib__/lib.d.ts';

const OPTIONS: ts.CompilerOptions = {
  noLib: true,
  noEmit: true,
  types: [],
  skipLibCheck: true,
  allowJs: false,
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
};

/**
 * Analyse the exports of a declaration file using a virtual, in-memory TypeScript program.
 * Only tarball text is read; nothing on disk is touched and no package code runs.
 */
export function analyzeDeclarations(
  entry: string,
  files: Map<string, string>,
): DeclarationAnalysis | undefined {
  const read = (f: string): string | undefined => {
    if (f === LIB) return '';
    return f.startsWith(ROOT) ? files.get(f.slice(ROOT.length)) : undefined;
  };
  const dirs = new Set<string>();
  for (const k of files.keys()) {
    const parts = k.split('/');
    for (let i = 1; i < parts.length; i++) dirs.add(`${ROOT}${parts.slice(0, i).join('/')}`);
  }
  dirs.add(ROOT.slice(0, -1));
  const host: ts.CompilerHost = {
    getSourceFile: (f, lang) => {
      const t = read(f);
      return t === undefined ? undefined : ts.createSourceFile(f, t, lang, true);
    },
    getDefaultLibFileName: () => LIB,
    writeFile: () => {},
    getCurrentDirectory: () => ROOT,
    getDirectories: () => [],
    fileExists: (f) => read(f) !== undefined,
    readFile: read,
    directoryExists: (d) => dirs.has(d.replace(/\/$/, '')),
    getCanonicalFileName: (f) => f,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => '\n',
    realpath: (f) => f,
  };
  const entryPath = ROOT + entry;
  if (read(entryPath) === undefined) return undefined;
  const program = ts.createProgram({ rootNames: [entryPath], options: OPTIONS, host });
  const checker = program.getTypeChecker();
  const sf = program.getSourceFile(entryPath);
  if (!sf) return undefined;
  const moduleSym = checker.getSymbolAtLocation(sf) ?? (sf as unknown as { symbol?: ts.Symbol }).symbol;
  const notes: string[] = [];
  if (!moduleSym) {
    return {
      names: new Map(),
      complete: false,
      exportEquals: false,
      notes: ['declaration file is not an ES module (global script)'],
    };
  }

  const names = new Map<string, { file: string; line: number }>();
  const locate = (s: ts.Symbol): { file: string; line: number } => {
    const decl = s.declarations?.[0];
    if (!decl) return { file: entry, line: 1 };
    const dsf = decl.getSourceFile();
    return {
      file: dsf.fileName.startsWith(ROOT) ? dsf.fileName.slice(ROOT.length) : dsf.fileName,
      line: dsf.getLineAndCharacterOfPosition(decl.getStart(dsf)).line + 1,
    };
  };

  let exportEquals = false;
  for (const s of checker.getExportsOfModule(moduleSym)) {
    if (s.name === 'export=') {
      exportEquals = true;
      const target = s.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(s) : s;
      for (const m of target.exports?.values() ?? []) names.set(m.name, locate(m));
      const type = checker.getTypeOfSymbol(target);
      if (type.flags & ts.TypeFlags.Any) notes.push('`export =` target type could not be resolved');
      for (const p of checker.getPropertiesOfType(type)) if (!names.has(p.name)) names.set(p.name, locate(p));
      if (!notes.length) names.set('default', locate(s));
      else names.set('default', locate(s));
    } else {
      names.set(s.name, locate(s));
    }
  }

  // Completeness: any `export * from 'external'` we cannot resolve hides names from us.
  let complete = notes.length === 0;
  for (const file of program.getSourceFiles()) {
    if (!file.fileName.startsWith(ROOT)) continue;
    for (const st of file.statements) {
      if (
        ts.isExportDeclaration(st) &&
        !st.exportClause &&
        st.moduleSpecifier &&
        ts.isStringLiteralLike(st.moduleSpecifier)
      ) {
        const resolved = ts.resolveModuleName(
          st.moduleSpecifier.text,
          file.fileName,
          OPTIONS,
          host,
        ).resolvedModule;
        if (!resolved) {
          complete = false;
          notes.push(
            `unresolved \`export * from "${st.moduleSpecifier.text}"\` in ${file.fileName.slice(ROOT.length)}`,
          );
        }
      }
    }
  }
  return { names, complete, exportEquals, notes };
}

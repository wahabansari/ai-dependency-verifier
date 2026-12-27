import { collectRecommendations } from './advice.js';
import { ageFindings, licenseFindings } from './checks-policy.js';
import path from 'node:path';
import semver from 'semver';
import { DepverifyError, errorMessage } from './errors.js';
import { makeFinding } from './findings.js';
import type { Context } from './context.js';
import type { Finding, PackageResult, Report } from './types.js';
import { compatibilityFindings, inspectTarball } from './checks-tarball.js';
import {
  fetchManifest,
  identityFindings,
  resolveRegistrySpec,
  scriptFindings,
  signatureFindings,
  type ResolvedPackage,
} from './checks-metadata.js';
import { scanVulnerabilities, type VulnTarget } from './checks-vuln.js';
import { applyPolicy, decide, finalizePackages, summarize } from '../policy/engine.js';
import { type ImportRef, splitSpecifier } from '../parser/imports.js';
import { parsePackageSpec, type ParsedSpec } from '../parser/package-spec.js';
import { declaredDependencies, readProjectPackageJson } from '../parser/package-json.js';
import type { LockEntry } from '../parser/package-lock.js';
import { loadBaseline } from './changed.js';
import { verifyPypi } from './pypi.js';
import { readAnyLock } from '../parser/other-locks.js';
import { scanSource } from '../parser/source-scanner.js';
import { mapLimit } from '../utils/concurrency.js';
import { pathExists } from '../utils/filesystem.js';

type RegistrySpec = Extract<ParsedSpec, { kind: 'registry' }>;

const NOT_CHECKED_BASE = [
  "Package code is never executed: runtime behaviour, malware and obfuscated payloads are outside this tool's scope.",
  'Provenance attestations are only cryptographically verified with --verify-provenance.',
  'Dynamic exports and non-literal imports cannot be confirmed statically and are reported as UNKNOWN.',
  'An empty OSV result means "no known advisory", not "safe".',
];

interface ItemResult {
  pkg: PackageResult;
  findings: Finding[];
}

function unsupportedFinding(spec: Extract<ParsedSpec, { kind: 'unsupported' }>): Finding {
  return makeFinding({
    rule: 'spec.unsupported',
    check: 'Package Source',
    status: 'SKIPPED',
    severity: 'info',
    package: spec.name ?? spec.raw,
    description: `"${spec.raw}" is a ${spec.reason} dependency; it is not served by the public npm registry and was not verified.`,
    evidence: [`reason: ${spec.reason}`],
    source: 'dependency parser',
    recommendation: 'Review this dependency manually.',
  });
}

/** Full verification of one resolved registry package. */
async function verifyResolved(
  r: ResolvedPackage,
  ctx: Context,
  opts: { refs: ImportRef[]; downloadTarball: boolean; lockIntegrity?: string },
): Promise<Finding[]> {
  const findings: Finding[] = [];
  const { manifest, findings: mf } = await fetchManifest(r, ctx);
  findings.push(...mf);
  if (!manifest) return findings;
  if (opts.lockIntegrity && manifest.dist?.integrity && opts.lockIntegrity !== manifest.dist.integrity) {
    findings.push(
      makeFinding({
        rule: 'integrity.mismatch',
        check: 'Lockfile Integrity',
        status: 'BLOCK',
        severity: 'critical',
        package: r.name,
        version: r.version,
        description:
          'The integrity recorded in the lockfile differs from what the registry now serves for this version.',
        evidence: [`lockfile: ${opts.lockIntegrity}`, `registry: ${manifest.dist.integrity}`],
        source: 'lockfile vs npm registry',
        recommendation: 'Do not install. Investigate before regenerating the lockfile.',
      }),
    );
  }
  findings.push(...(await identityFindings(manifest, ctx)));
  findings.push(...(await signatureFindings(manifest, ctx)));
  findings.push(...(await ageFindings(r.name, r.version, ctx)));
  findings.push(...licenseFindings(manifest, ctx));
  let scripts = manifest.scripts;
  let files: Map<string, string> | undefined;
  if (opts.downloadTarball) {
    const t = await inspectTarball(manifest, ctx);
    findings.push(...t.findings);
    if (t.tarballScripts) scripts = t.tarballScripts;
    files = t.snapshot?.files;
    if (t.snapshot && opts.refs.length) findings.push(...compatibilityFindings(opts.refs, t.snapshot));
    else if (opts.refs.length && !t.snapshot) {
      findings.push(
        makeFinding({
          rule: 'import.unknown',
          check: 'API Compatibility',
          status: 'UNKNOWN',
          severity: 'low',
          package: r.name,
          version: r.version,
          description: 'Imports could not be checked because the package tarball could not be inspected.',
          evidence: [],
          source: 'static analysis',
        }),
      );
    }
  }
  findings.push(...scriptFindings(r.name, r.version, scripts, files));
  return findings;
}

function dynamicImportFindings(refs: ImportRef[]): Finding[] {
  return refs
    .filter((r) => r.specifier === null)
    .slice(0, 50)
    .map((ref) =>
      makeFinding({
        rule: 'import.dynamic',
        check: 'API Compatibility',
        status: 'UNKNOWN',
        severity: 'info',
        package: '(source)',
        description: `[UNKNOWN] ${ref.kind} with a non-literal module specifier cannot be resolved statically.`,
        evidence: [],
        source: 'static analysis',
        location: { file: ref.file, line: ref.line, column: ref.column },
      }),
    );
}

async function loadRefs(ctx: Context): Promise<{ refs: ImportRef[]; notes: string[] }> {
  const targets = [ctx.opts.codeFile, ctx.opts.source].filter((x): x is string => !!x);
  const refs: ImportRef[] = [];
  const notes: string[] = [];
  for (const t of targets) {
    const abs = path.resolve(ctx.opts.cwd, t);
    if (!(await pathExists(abs))) throw new DepverifyError(`Source path not found: ${t}`, 'usage');
    const res = await scanSource(abs, ctx.opts.cwd);
    refs.push(...res.imports);
    notes.push(`${res.filesScanned} source file(s) scanned in ${t}`);
    for (const s of res.skipped) notes.push(`skipped ${s.file}: ${s.reason}`);
  }
  return { refs, notes };
}

async function buildReport(
  command: 'verify' | 'scan',
  target: string,
  ctx: Context,
  packages: PackageResult[],
  rawFindings: Finding[],
  extra: { notChecked?: string[]; stats?: Record<string, number | string>; queriedAt?: string } = {},
): Promise<Report> {
  const findings = applyPolicy(rawFindings, ctx.policy);
  const pkgs = finalizePackages(packages, findings);
  const { summary, findingSummary } = summarize(findings, pkgs);
  const decision = decide(findings, ctx.opts.failOn, ctx.opts.offline);
  const advice = await collectRecommendations(ctx, command, pkgs, findings);
  const sources = [...ctx.contacted].map((name) => ({
    name,
    url: name.startsWith('OSV') ? 'https://api.osv.dev' : name.includes('npm') ? ctx.registry.base : 'n/a',
    ...(name.startsWith('OSV') && extra.queriedAt ? { queriedAt: extra.queriedAt } : {}),
  }));
  return {
    schemaVersion: '1',
    tool: { name: 'depverify', version: ctx.toolVersion },
    generatedAt: new Date().toISOString(),
    command,
    target,
    packages: pkgs,
    findings,
    summary,
    findingSummary,
    result: decision.result,
    exitCode: decision.exitCode,
    notChecked: [
      ...(extra.notChecked ?? []),
      ...advice.notes,
      ...NOT_CHECKED_BASE,
      ...(ctx.opts.offline ? ['Offline mode: only cached data was used; uncached checks are UNKNOWN.'] : []),
    ],
    recommendations: advice.recommendations,
    stats: { requests: ctx.http.requestCount, ...(extra.stats ?? {}) },
    sources,
  };
}

// ---------------------------------------------------------------- verify

export async function runVerify(rawSpecs: string[], ctx: Context): Promise<Report> {
  if (rawSpecs.length === 0)
    throw new DepverifyError('Provide at least one package spec, e.g. "lodash@4.17.21".', 'usage');
  const isPypi = (s: string) => s.startsWith('pypi:');
  const pypi = await mapLimit(rawSpecs.filter(isPypi), ctx.opts.concurrency, (s) => verifyPypi(s, ctx));
  const parsed = rawSpecs.filter((s) => !isPypi(s)).map((s) => parsePackageSpec(s));
  const { refs, notes } = await loadRefs(ctx);
  const sourceNotes = notes.length ? [`Source analysis: ${notes.join('; ')}`] : [];

  const results = await mapLimit(parsed, ctx.opts.concurrency, async (spec): Promise<ItemResult> => {
    if (spec.kind === 'unsupported') {
      return {
        pkg: { name: spec.name ?? spec.raw, direct: true, status: 'SKIPPED' },
        findings: [unsupportedFinding(spec)],
      };
    }
    const { findings, resolved } = await resolveRegistrySpec(spec, ctx);
    const pkg: PackageResult = {
      name: spec.name,
      requested: spec.raw,
      direct: true,
      status: 'UNKNOWN',
      ...(resolved ? { version: resolved.version } : {}),
    };
    if (!resolved) return { pkg, findings };
    const mine = refs.filter((r) => r.specifier !== null && splitSpecifier(r.specifier)?.name === spec.name);
    const rest = await verifyResolved(resolved, ctx, { refs: mine, downloadTarball: true });
    const aliasNote = spec.alias
      ? [
          makeFinding({
            rule: 'spec.alias',
            check: 'Package Source',
            status: 'PASS',
            severity: 'info',
            package: spec.name,
            version: resolved.version,
            description: `Alias "${spec.alias}" points at registry package "${spec.name}".`,
            evidence: [`input: ${spec.raw}`],
            source: 'dependency parser',
          }),
        ]
      : [];
    return { pkg, findings: [...findings, ...aliasNote, ...rest] };
  });

  const registryResolved = results
    .filter((r) => r.pkg.version)
    .map((r) => ({ name: r.pkg.name, version: r.pkg.version as string, direct: true }));
  const findings = [...results, ...pypi].flatMap((r) => r.findings);
  const singleScope = registryResolved.length === 1 ? registryResolved[0]!.name : '(requested packages)';
  const vuln = await scanVulnerabilities(registryResolved, ctx, singleScope);
  findings.push(...vuln.findings);
  if (refs.length) findings.push(...dynamicImportFindings(refs));
  return await buildReport(
    'verify',
    rawSpecs.join(' '),
    ctx,
    [...results, ...pypi].map((r) => r.pkg),
    findings,
    {
      notChecked: [
        'Only the requested package(s) were checked for advisories; their transitive dependencies were not scanned. Use "depverify scan" on a project with a lockfile.',
        ...sourceNotes,
        ...(pypi.length
          ? [
              'PyPI: only existence, version, yanked, age and advisories are checked; no file, signature, license or dependency checks.',
            ]
          : []),
      ],
      ...(vuln.queriedAt ? { queriedAt: vuln.queriedAt } : {}),
      stats: { packagesRequested: rawSpecs.length, vulnerabilityQueries: vuln.packagesQueried },
    },
  );
}

// ------------------------------------------------------------------ scan

interface DirectDep {
  name: string;
  range: string;
  section: string;
  lock?: LockEntry;
}

function isDirectLockEntry(e: LockEntry, declared: Set<string>): boolean {
  const key = e.aliasOf ?? e.name;
  if (!declared.has(key)) return false;
  return e.path === `node_modules/${key}` || e.path === key;
}

export async function runScan(ctx: Context): Promise<Report> {
  const cwd = path.resolve(ctx.opts.cwd);
  const pkgJson = await readProjectPackageJson(cwd);
  const lock = await readAnyLock(cwd, declaredDependencies(pkgJson));
  const lockName = lock?.source ?? 'package-lock.json';
  const declared = declaredDependencies(pkgJson).filter((d) => d.section !== 'peerDependencies');
  const declaredNames = new Set(declared.map((d) => d.name));
  const findings: Finding[] = [];
  const packages: PackageResult[] = [];
  const stats: Record<string, number | string> = { lockfileVersion: lock?.lockfileVersion ?? 'none' };
  const projectName = pkgJson.name ?? path.basename(cwd);

  // Source imports
  const sourceTarget = ctx.opts.source ?? ctx.opts.codeFile ?? '.';
  const abs = path.resolve(cwd, sourceTarget);
  let refs: ImportRef[] = [];
  const noteLines: string[] = [];
  if (await pathExists(abs)) {
    const scanned = await scanSource(abs, cwd);
    refs = scanned.imports;
    stats.sourceFilesScanned = scanned.filesScanned;
    for (const s of scanned.skipped) noteLines.push(`skipped ${s.file}: ${s.reason}`);
  } else {
    throw new DepverifyError(`Source path not found: ${sourceTarget}`, 'usage');
  }
  const importedNames = new Set<string>();
  for (const r of refs) {
    const s = r.specifier ? splitSpecifier(r.specifier) : undefined;
    if (s && s.name !== pkgJson.name && !s.name.startsWith('@types/')) importedNames.add(s.name);
  }

  // Dependency graph
  const graph: VulnTarget[] = [];
  const direct: DirectDep[] = [];
  if (lock) {
    const registryEntries: LockEntry[] = [];
    for (const e of lock.entries) {
      if (e.path === '') continue;
      if (e.kind === 'registry' && e.version && semver.valid(e.version)) registryEntries.push(e);
      else if (e.kind !== 'registry' || !semver.valid(e.version)) {
        findings.push(
          unsupportedFinding({
            kind: 'unsupported',
            raw: `${e.aliasOf ?? e.name}@${e.version || e.resolved || '?'}`,
            reason:
              e.kind === 'git'
                ? 'git'
                : e.kind === 'link'
                  ? 'workspace'
                  : e.kind === 'file'
                    ? 'file'
                    : 'remote',
            name: e.name,
          }),
        );
      }
    }
    for (const e of registryEntries) {
      const isDirect = isDirectLockEntry(e, declaredNames);
      graph.push({ name: e.name, version: e.version, direct: isDirect, dev: e.dev });
    }
    for (const d of declared) {
      const entry = registryEntries.find((e) => isDirectLockEntry(e, new Set([d.name])));
      if (!entry) {
        const nonRegistry = lock.entries.find(
          (e) => (e.aliasOf ?? e.name) === d.name && e.kind !== 'registry',
        );
        if (!nonRegistry) {
          findings.push(
            makeFinding({
              rule: 'lock.mismatch',
              check: 'Lockfile Consistency',
              status: 'WARN',
              severity: 'medium',
              package: d.name,
              description: `package.json declares ${d.name}@${d.range} but ${lockName} has no matching entry.`,
              evidence: [],
              source: `package.json vs ${lockName}`,
              recommendation: 'Run "npm install" to refresh the lockfile.',
            }),
          );
        }
        continue;
      }
      if (
        semver.validRange(d.range) &&
        !semver.satisfies(entry.version, d.range, { includePrerelease: true }) &&
        !d.range.startsWith('npm:')
      ) {
        findings.push(
          makeFinding({
            rule: 'lock.mismatch',
            check: 'Lockfile Consistency',
            status: 'WARN',
            severity: 'medium',
            package: d.name,
            version: entry.version,
            description: `Locked version ${entry.version} does not satisfy package.json range "${d.range}".`,
            evidence: [],
            source: `package.json vs ${lockName}`,
            recommendation: 'Run "npm install" to refresh the lockfile.',
          }),
        );
      }
      direct.push({ ...d, lock: entry });
    }
    stats.lockEntries = lock.entries.length;
  } else {
    findings.push(
      makeFinding({
        rule: 'lock.missing',
        check: 'Lockfile',
        status: 'WARN',
        severity: 'medium',
        package: projectName,
        description:
          'No lockfile (package-lock.json, pnpm-lock.yaml or yarn.lock): only direct dependencies resolved from their ranges today can be checked; transitive dependencies and your actual installed versions are not covered.',
        evidence: [],
        source: 'project',
        recommendation: 'Commit a lockfile and re-run the scan.',
      }),
    );
    for (const d of declared) direct.push({ ...d });
  }

  // Names that are declared, captured before --changed-only narrows the lists.
  const directNames = new Set(direct.map((d) => d.name));
  if (ctx.opts.changedSince) {
    const base = await loadBaseline(cwd, ctx.opts.changedSince);
    const unchanged = (name: string, version: string) => base.locked.has(`${name}@${version}`);
    const changed = direct.filter(
      (d) =>
        base.declared.get(d.name) !== d.range ||
        (d.lock !== undefined && !unchanged(d.lock.name, d.lock.version)),
    );
    direct.splice(0, direct.length, ...changed);
    graph.splice(0, graph.length, ...graph.filter((g) => !unchanged(g.name, g.version)));
    stats.changedDependencies = direct.length;
  }

  ctx.log.info(
    `Checking ${direct.length} direct dependenc${direct.length === 1 ? 'y' : 'ies'}; ${graph.length} package version(s) in the lockfile graph...`,
  );
  // Direct dependencies (detailed)
  const directResults = await mapLimit(direct, ctx.opts.concurrency, async (d): Promise<ItemResult> => {
    const specText = `${d.name}@${d.range}`;
    let spec: ParsedSpec;
    try {
      spec = parsePackageSpec(d.lock ? `${d.lock.name}@${d.lock.version}` : specText);
    } catch (err) {
      return {
        pkg: { name: d.name, direct: true, status: 'SKIPPED' },
        findings: [
          makeFinding({
            rule: 'spec.unsupported',
            check: 'Package Source',
            status: 'SKIPPED',
            severity: 'info',
            package: d.name,
            description: `Dependency spec "${d.range}" could not be interpreted: ${errorMessage(err)}`,
            evidence: [],
            source: 'dependency parser',
          }),
        ],
      };
    }
    if (spec.kind === 'unsupported')
      return { pkg: { name: d.name, direct: true, status: 'SKIPPED' }, findings: [unsupportedFinding(spec)] };
    const { findings: f1, resolved } = await resolveRegistrySpec(spec, ctx);
    const pkg: PackageResult = {
      name: spec.name,
      requested: d.range,
      direct: true,
      status: 'UNKNOWN',
      ...(resolved ? { version: resolved.version } : {}),
    };
    if (!resolved) return { pkg, findings: f1 };
    if (!d.lock) graph.push({ name: resolved.name, version: resolved.version, direct: true });
    const mineRefs = refs.filter((r) => r.specifier !== null && splitSpecifier(r.specifier)?.name === d.name);
    const hasInstallScript = resolved.packument.versions[resolved.version]?.hasInstallScript === true;
    const download = mineRefs.length > 0 || hasInstallScript;
    const rest = await verifyResolved(resolved, ctx, {
      refs: mineRefs,
      downloadTarball: download,
      ...(d.lock?.integrity ? { lockIntegrity: d.lock.integrity } : {}),
    });
    return { pkg, findings: [...f1, ...rest] };
  });
  for (const r of directResults) {
    packages.push(r.pkg);
    findings.push(...r.findings);
  }

  // Imports of packages that are not direct dependencies
  const undeclared = [...importedNames].filter((n) => !directNames.has(n));
  const undeclaredResults = await mapLimit(
    undeclared,
    ctx.opts.concurrency,
    async (name): Promise<ItemResult> => {
      const inLock = lock?.entries.find((e) => (e.aliasOf ?? e.name) === name && e.kind === 'registry');
      const first = refs.find((r) => r.specifier !== null && splitSpecifier(r.specifier)?.name === name)!;
      const loc = { file: first.file, line: first.line, column: first.column };
      const { findings: f1, resolved } = await resolveRegistrySpec(
        {
          name,
          raw: name,
          selector: inLock ? 'exact' : 'default',
          value: inLock ? inLock.version : 'latest',
        } as RegistrySpec,
        ctx,
      );
      const pkg: PackageResult = {
        name,
        direct: false,
        status: 'UNKNOWN',
        ...(resolved ? { version: resolved.version } : {}),
      };
      const located = f1.map((f) =>
        f.status === 'BLOCK'
          ? {
              ...f,
              location: loc,
              description: `${f.description} Imported at ${loc.file}:${loc.line} but not declared in package.json.`,
            }
          : f,
      );
      if (resolved) {
        located.push(
          makeFinding({
            rule: 'import.undeclared',
            check: 'Declared Dependencies',
            status: 'WARN',
            severity: 'medium',
            package: name,
            version: resolved.version,
            description: `"${name}" is imported in source but is not a dependency in package.json${inLock ? ' (it is only installed transitively)' : ''}.`,
            evidence: [`first import: ${loc.file}:${loc.line}`],
            source: 'static analysis',
            recommendation: `Add it with an exact, verified version, e.g. npm install ${name}@${resolved.version}.`,
            location: loc,
          }),
        );
        if (inLock) {
          const rest = await verifyResolved(resolved, ctx, {
            refs: refs.filter((r) => r.specifier !== null && splitSpecifier(r.specifier)?.name === name),
            downloadTarball: true,
          });
          located.push(...rest);
          graph.push({ name, version: resolved.version, direct: false });
        }
      }
      return { pkg, findings: located };
    },
  );
  for (const r of undeclaredResults) {
    packages.push(r.pkg);
    findings.push(...r.findings);
  }

  ctx.log.info(`Querying OSV.dev for ${graph.length} package version(s)...`);
  // Vulnerabilities across the graph
  const vuln = await scanVulnerabilities(graph, ctx, projectName);
  findings.push(...vuln.findings);
  findings.push(...dynamicImportFindings(refs));
  stats.vulnerabilityQueries = vuln.packagesQueried;
  stats.directDependencies = direct.length;

  return await buildReport('scan', projectName, ctx, packages, findings, {
    notChecked: [
      'Transitive dependencies: advisories (OSV) were checked, but their tarballs were not downloaded or inspected.',
      'Direct dependencies: tarballs are downloaded only when your source imports them or they define install scripts; others get metadata, signature and lockfile-integrity checks.',
      ...noteLines,
      ...(ctx.opts.changedSince
        ? [`--changed-only: dependencies unchanged since ${ctx.opts.changedSince} were NOT checked.`]
        : []),
    ],
    stats,
    ...(vuln.queriedAt ? { queriedAt: vuln.queriedAt } : {}),
  });
}

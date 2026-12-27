import { makeFinding } from './findings.js';
import type { Finding } from './types.js';
import type { Context } from './context.js';
import { serviceFinding } from './service-errors.js';
import { findTyposquatCandidate, POPULAR_PACKAGES } from '../inspector/identity.js';
import { analyzeScripts } from '../inspector/scripts.js';
import type { Packument, VersionManifest } from '../registry/metadata.js';
import { repositoryUrl } from '../registry/metadata.js';
import { resolveVersion, type Resolution } from '../registry/versions.js';
import type { ParsedSpec } from '../parser/package-spec.js';
import { inspectProvenance, verifyRegistrySignature } from '../security/provenance.js';
import { verifyProvenance, type ProvenanceVerdict } from '../security/provenance-verify.js';
import { errorMessage } from './errors.js';

type RegistrySpec = Extract<ParsedSpec, { kind: 'registry' }>;

export interface ResolvedPackage {
  name: string;
  version: string;
  requested: string;
  packument: Packument;
}

export async function resolveRegistrySpec(
  spec: Pick<RegistrySpec, 'name' | 'selector' | 'value' | 'raw'>,
  ctx: Context,
): Promise<{ findings: Finding[]; resolved?: ResolvedPackage }> {
  ctx.contacted.add('npm registry');
  let packument: Packument | null;
  try {
    packument = await ctx.registry.packument(spec.name);
  } catch (err) {
    return { findings: [serviceFinding(err, spec.name, 'Package existence check')] };
  }
  const src = `${ctx.registry.baseFor(spec.name)}/${spec.name.replace('/', '%2F')}`;
  if (!packument) {
    return {
      findings: [
        makeFinding({
          rule: 'package.not-found',
          check: 'Package Existence',
          status: 'BLOCK',
          severity: 'critical',
          package: spec.name,
          description:
            'The npm registry did not return this package (HTTP 404). It may be hallucinated, misspelled, or unpublished.',
          evidence: [`GET ${src} -> 404`],
          source: 'npm registry',
          recommendation:
            'Do not install. Check the exact name; AI assistants sometimes invent package names.',
          reference: src,
        }),
      ],
    };
  }
  const res: Resolution = resolveVersion(packument, spec);
  if (!res.ok) {
    return {
      findings: [
        makeFinding({
          rule: res.reason === 'invalid' ? 'version.invalid' : 'version.missing',
          check: 'Package Version Verification',
          status: 'BLOCK',
          severity: 'high',
          package: spec.name,
          description: res.message,
          evidence: [`requested: ${res.requested}`, `registry: ${src}`],
          source: 'npm registry',
          recommendation: 'Select a version that is actually published.',
          reference: src,
        }),
      ],
    };
  }
  const findings: Finding[] = [
    makeFinding({
      rule: 'version.resolved',
      check: 'Package Version Verification',
      status: 'PASS',
      severity: 'info',
      package: spec.name,
      version: res.version,
      description: `Package exists and version ${res.version} is published.`,
      evidence: [
        `requested: ${res.requested}`,
        `resolved: ${res.version}`,
        `method: ${res.method}`,
        ...(res.note ? [res.note] : []),
      ],
      source: 'npm registry',
      reference: src,
    }),
  ];
  const dep = packument.versions[res.version]?.deprecated;
  if (dep) {
    findings.push(
      makeFinding({
        rule: 'version.deprecated',
        check: 'Package Deprecation',
        status: 'WARN',
        severity: 'medium',
        package: spec.name,
        version: res.version,
        description: 'This version is marked deprecated by its maintainers.',
        evidence: [typeof dep === 'string' ? `message: ${dep.slice(0, 300)}` : 'deprecated: true'],
        source: 'npm registry',
        recommendation: 'Prefer a non-deprecated version.',
      }),
    );
  }
  return {
    findings,
    resolved: { name: spec.name, version: res.version, requested: res.requested, packument },
  };
}

export async function fetchManifest(
  r: ResolvedPackage,
  ctx: Context,
): Promise<{ manifest?: VersionManifest; findings: Finding[] }> {
  try {
    const manifest = await ctx.registry.manifest(r.name, r.version);
    if (!manifest) {
      return {
        findings: [
          makeFinding({
            rule: 'metadata.unavailable',
            check: 'Package Metadata',
            status: 'UNKNOWN',
            severity: 'medium',
            package: r.name,
            version: r.version,
            description: 'The registry lists this version but did not return its manifest.',
            evidence: [],
            source: 'npm registry',
            incomplete: true,
          }),
        ],
      };
    }
    return { manifest, findings: [] };
  } catch (err) {
    return { findings: [serviceFinding(err, r.name, 'Package metadata retrieval', r.version)] };
  }
}

export async function identityFindings(manifest: VersionManifest, ctx: Context): Promise<Finding[]> {
  const out: Finding[] = [];
  const repo = repositoryUrl(manifest.repository);
  const maintainers = (manifest.maintainers ?? [])
    .map((m) => m.name)
    .filter(Boolean)
    .slice(0, 5);
  out.push(
    makeFinding({
      rule: 'identity.summary',
      check: 'Package Identity',
      status: 'PASS',
      severity: 'info',
      package: manifest.name,
      version: manifest.version,
      description: 'Publisher-declared identity metadata (not independently verified).',
      evidence: [
        `repository: ${repo ?? '(none declared)'}`,
        `maintainers: ${maintainers.join(', ') || '(none listed)'}`,
        ...(manifest.homepage ? [`homepage: ${manifest.homepage}`] : []),
      ],
      source: 'npm registry',
    }),
  );
  const cand = findTyposquatCandidate(manifest.name, [...POPULAR_PACKAGES, ...ctx.policy.popularPackages]);
  if (cand) {
    const downloads = await ctx.registry.weeklyDownloads(manifest.name);
    if (downloads === undefined || downloads < 500_000) {
      out.push(
        makeFinding({
          rule: 'identity.typosquat',
          check: 'Possible Typosquatting (heuristic)',
          status: 'WARN',
          severity: 'medium',
          package: manifest.name,
          version: manifest.version,
          description: `Name is very similar to popular package "${cand.similarTo}" (${cand.reason}). This is a heuristic signal, not proof of malice.`,
          evidence: [`similar to: ${cand.similarTo}`, `weekly downloads: ${downloads ?? 'unknown'}`],
          source: 'name similarity + api.npmjs.org downloads',
          recommendation: `Confirm you meant "${manifest.name}" and not "${cand.similarTo}".`,
        }),
      );
    }
  }
  return out;
}

export async function signatureFindings(manifest: VersionManifest, ctx: Context): Promise<Finding[]> {
  const dist = manifest.dist;
  const out: Finding[] = [];
  let keys;
  if ((dist?.signatures?.length ?? 0) > 0) {
    try {
      keys = await ctx.registry.keys(ctx.registry.baseFor(manifest.name));
    } catch {
      keys = undefined;
    }
  }
  const sig = verifyRegistrySignature(manifest.name, manifest.version, dist, keys);
  const base = {
    package: manifest.name,
    version: manifest.version,
    check: 'Registry Signature',
    source: 'npm registry signing keys',
    evidence: [sig.detail],
  };
  if (sig.state === 'VERIFIED') {
    out.push(
      makeFinding({
        ...base,
        rule: 'signature.verified',
        status: 'PASS',
        severity: 'info',
        description: 'The npm registry signature for this version is cryptographically valid.',
        evidence: [`state: VERIFIED`, sig.detail],
      }),
    );
  } else if (sig.state === 'INVALID') {
    out.push(
      makeFinding({
        ...base,
        rule: 'signature.invalid',
        status: 'BLOCK',
        severity: 'critical',
        description: 'The registry signature does not verify: metadata may have been tampered with.',
        recommendation: 'Do not install; report to the registry.',
      }),
    );
  } else if (sig.state === 'UNKNOWN') {
    out.push(
      makeFinding({
        ...base,
        rule: 'signature.unknown',
        status: 'UNKNOWN',
        severity: 'low',
        description: 'The registry signature could not be checked.',
      }),
    );
  } else {
    out.push(
      makeFinding({
        ...base,
        rule: 'signature.missing',
        status: 'SKIPPED',
        severity: 'info',
        description: 'No registry signature is available for this version.',
        evidence: ['state: NOT_AVAILABLE', sig.detail],
      }),
    );
  }
  const prov = inspectProvenance(dist);
  if (prov.state === 'PRESENT_NOT_VERIFIED' && ctx.opts.verifyProvenance) {
    out.push(await provenanceFinding(manifest, prov.url!, ctx));
  } else if (prov.state === 'PRESENT_NOT_VERIFIED') {
    out.push(
      makeFinding({
        rule: 'provenance.present',
        check: 'Provenance',
        status: 'PASS',
        severity: 'info',
        package: manifest.name,
        version: manifest.version,
        description:
          'A provenance attestation is advertised (PRESENT BUT NOT VERIFIED by this tool). Provenance does not prove a package is free of malware.',
        evidence: [
          'state: PRESENT_NOT_VERIFIED',
          `attestations: ${prov.url}`,
          ...(prov.predicateType ? [`predicate: ${prov.predicateType}`] : []),
        ],
        source: 'npm registry',
        reference: 'https://docs.npmjs.com/generating-provenance-statements/',
      }),
    );
  } else {
    out.push(
      makeFinding({
        rule: 'provenance.missing',
        check: 'Provenance',
        status: 'SKIPPED',
        severity: 'info',
        package: manifest.name,
        version: manifest.version,
        description: 'No provenance attestation is available for this version (state: NOT_AVAILABLE).',
        evidence: [prov.detail],
        source: 'npm registry',
        recommendation: 'Informational; many legitimate packages publish without provenance.',
        reference: 'https://docs.npmjs.com/generating-provenance-statements/',
      }),
    );
  }
  return out;
}

async function provenanceFinding(manifest: VersionManifest, url: string, ctx: Context): Promise<Finding> {
  const { name, version } = manifest;
  const base = {
    package: name,
    version,
    check: 'Provenance',
    source: 'npm attestations + Sigstore',
    reference: 'https://docs.npmjs.com/generating-provenance-statements/',
  };
  let verdict: ProvenanceVerdict;
  try {
    // The attestation URL comes from registry metadata, so it must stay on the registry host.
    const target = new URL(url);
    if (target.protocol !== 'https:' || target.host !== ctx.registry.hostFor(name))
      throw new Error(`attestation URL is not on the registry host: ${target.host}`);
    ctx.contacted.add('npm attestations');
    ctx.contacted.add('Sigstore trust root (tuf-repo-cdn.sigstore.dev)');
    const res = await ctx.http.json(url, { cacheKey: `attestation:${url}`, ttlMs: 24 * 3_600_000 });
    verdict = await verifyProvenance(res.data, name, version, manifest.dist?.integrity, ctx.bundleVerifier);
  } catch (err) {
    verdict = { state: 'UNKNOWN', detail: errorMessage(err) };
  }
  if (verdict.state === 'VERIFIED')
    return makeFinding({
      ...base,
      rule: 'provenance.verified',
      status: 'PASS',
      severity: 'info',
      description:
        'Provenance verified: it was signed by the identity below for this exact tarball. That says where it was built, not that the code is safe.',
      evidence: ['state: VERIFIED', `signer: ${verdict.identity}`, `issuer: ${verdict.issuer}`],
    });
  if (verdict.state === 'INVALID')
    return makeFinding({
      ...base,
      rule: 'provenance.invalid',
      status: 'BLOCK',
      severity: 'critical',
      description: 'The provenance attestation does not verify for this package.',
      evidence: [verdict.detail],
      recommendation: 'Do not install until the publisher or registry explains this.',
    });
  return makeFinding({
    ...base,
    rule: 'provenance.unverified',
    status: 'UNKNOWN',
    severity: 'low',
    description: 'Provenance is advertised but could not be verified.',
    evidence: [verdict.detail],
  });
}

export function scriptFindings(
  name: string,
  version: string,
  scripts: Record<string, string> | undefined,
  files?: Map<string, string>,
): Finding[] {
  const analysis = analyzeScripts(scripts, files);
  const out: Finding[] = [];
  if (analysis.scripts.length === 0) return out;
  const consumer = analysis.scripts.filter((s) => s.consumerRuns);
  out.push(
    makeFinding({
      rule: 'scripts.lifecycle',
      check: 'Installation Scripts',
      status: consumer.length ? 'WARN' : 'PASS',
      severity: consumer.length ? 'medium' : 'info',
      package: name,
      version,
      description: consumer.length
        ? `Package defines lifecycle script(s) that run on install: ${consumer.map((s) => s.name).join(', ')}.`
        : `Package defines publish-time scripts (${analysis.scripts.map((s) => s.name).join(', ')}) that npm does not run when installing it.`,
      evidence: analysis.scripts.map((s) => `${s.name}: ${s.command.slice(0, 300)}`),
      source: 'package.json',
      recommendation: consumer.length
        ? 'Review the script text before installing; consider installing with --ignore-scripts.'
        : undefined,
      reference: 'https://docs.npmjs.com/cli/using-npm/scripts',
    }),
  );
  if (analysis.hits.length) {
    out.push(
      makeFinding({
        rule: 'scripts.suspicious',
        check: 'Installation Script Heuristics',
        status: 'WARN',
        severity: 'high',
        package: name,
        version,
        description:
          'Heuristic scan flagged patterns in install-time scripts. This is NOT definitive malware detection; legitimate native packages can match.',
        evidence: analysis.hits.map((h) => `[${h.id}] ${h.reason} - ${h.origin}: "${h.snippet}"`),
        source: 'static heuristics (never executed)',
        recommendation: 'Manually review the flagged script/file.',
      }),
    );
  }
  return out;
}

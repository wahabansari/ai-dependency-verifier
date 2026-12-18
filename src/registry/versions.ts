import semver from 'semver';
import type { Packument } from './metadata.js';
import type { ParsedSpec } from '../parser/package-spec.js';

export type ResolutionMethod = 'exact' | 'range' | 'dist-tag' | 'default-latest';

export type Resolution =
  | { ok: true; version: string; method: ResolutionMethod; requested: string; note?: string }
  | {
      ok: false;
      reason: 'missing-version' | 'no-match' | 'unknown-tag' | 'invalid';
      requested: string;
      message: string;
    };

type RegistrySpec = Extract<ParsedSpec, { kind: 'registry' }>;

export function resolveVersion(
  packument: Packument,
  spec: Pick<RegistrySpec, 'selector' | 'value'>,
): Resolution {
  const versions = Object.keys(packument.versions);
  const requested = spec.selector === 'default' ? 'latest' : spec.value;
  switch (spec.selector) {
    case 'default':
    case 'tag': {
      const tag = spec.selector === 'default' ? 'latest' : spec.value;
      const target = packument['dist-tags'][tag];
      if (!target || !(target in packument.versions)) {
        return {
          ok: false,
          reason: 'unknown-tag',
          requested,
          message: `dist-tag "${tag}" does not exist (available: ${Object.keys(packument['dist-tags']).join(', ') || 'none'}).`,
        };
      }
      return {
        ok: true,
        version: target,
        method: spec.selector === 'default' ? 'default-latest' : 'dist-tag',
        requested,
        note: `dist-tag "${tag}" points to ${target}`,
      };
    }
    case 'exact': {
      const v = semver.valid(spec.value);
      if (!v)
        return {
          ok: false,
          reason: 'invalid',
          requested,
          message: `"${spec.value}" is not a valid semantic version.`,
        };
      // Match the registry's own key (may differ in build metadata form).
      const key = versions.find((x) => x === spec.value) ?? versions.find((x) => semver.eq(x, v));
      if (!key) {
        const near = versions
          .filter((x) => semver.valid(x))
          .sort(semver.rcompare)
          .slice(0, 5);
        return {
          ok: false,
          reason: 'missing-version',
          requested,
          message: `Version ${spec.value} was not found in the registry (latest published: ${near.join(', ') || 'none'}).`,
        };
      }
      return { ok: true, version: key, method: 'exact', requested };
    }
    case 'range': {
      const valid = versions.filter((x) => semver.valid(x));
      const matching = valid.filter((x) => semver.satisfies(x, spec.value));
      if (matching.length === 0) {
        return {
          ok: false,
          reason: 'no-match',
          requested,
          message: `No published version satisfies range "${spec.value}".`,
        };
      }
      const sorted = matching.sort(semver.rcompare);
      const nonDeprecated = sorted.find((x) => !packument.versions[x]?.deprecated);
      const chosen = nonDeprecated ?? (sorted[0] as string);
      return {
        ok: true,
        version: chosen,
        method: 'range',
        requested,
        note: `highest ${nonDeprecated ? 'non-deprecated ' : ''}version satisfying "${spec.value}" out of ${matching.length} match(es)`,
      };
    }
  }
}

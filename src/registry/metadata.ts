import { z } from 'zod';

const lenient = <T extends z.ZodType>(s: T) => s.optional().catch(undefined);
const StrMap = lenient(z.record(z.string(), z.string()));

export const DistSchema = z.looseObject({
  tarball: lenient(z.string()),
  integrity: lenient(z.string()),
  shasum: lenient(z.string()),
  fileCount: lenient(z.number()),
  unpackedSize: lenient(z.number()),
  signatures: lenient(z.array(z.looseObject({ keyid: z.string(), sig: z.string() }))),
  attestations: lenient(
    z.looseObject({
      url: z.string(),
      provenance: lenient(z.looseObject({ predicateType: lenient(z.string()) })),
    }),
  ),
});
export type Dist = z.infer<typeof DistSchema>;

export const VersionManifestSchema = z.looseObject({
  name: z.string(),
  version: z.string(),
  description: lenient(z.string()),
  dist: lenient(DistSchema),
  deprecated: lenient(z.union([z.string(), z.boolean()])),
  dependencies: StrMap,
  optionalDependencies: StrMap,
  peerDependencies: StrMap,
  engines: StrMap,
  scripts: StrMap,
  bin: lenient(z.union([z.string(), z.record(z.string(), z.string())])),
  main: lenient(z.string()),
  module: lenient(z.string()),
  types: lenient(z.string()),
  typings: lenient(z.string()),
  type: lenient(z.string()),
  exports: z.unknown().optional(),
  typesVersions: z.unknown().optional(),
  repository: z.unknown().optional(),
  homepage: lenient(z.string()),
  maintainers: lenient(z.array(z.looseObject({ name: lenient(z.string()) }))),
  hasInstallScript: lenient(z.boolean()),
  license: z.unknown().optional(),
  keywords: lenient(z.array(z.string())),
});
export type VersionManifest = z.infer<typeof VersionManifestSchema>;

export const PackumentSchema = z.looseObject({
  name: z.string(),
  'dist-tags': z.record(z.string(), z.string()),
  versions: z.record(
    z.string(),
    z.looseObject({
      version: lenient(z.string()),
      deprecated: lenient(z.union([z.string(), z.boolean()])),
      dist: lenient(DistSchema),
      hasInstallScript: lenient(z.boolean()),
    }),
  ),
  modified: lenient(z.string()),
});
export type Packument = z.infer<typeof PackumentSchema>;

export const RegistryKeysSchema = z.object({
  keys: z.array(
    z.looseObject({
      keyid: z.string(),
      keytype: lenient(z.string()),
      scheme: lenient(z.string()),
      key: z.string(),
      expires: z.string().nullable().optional().catch(undefined),
    }),
  ),
});
export type RegistryKeys = z.infer<typeof RegistryKeysSchema>['keys'];

export function repositoryUrl(repo: unknown): string | undefined {
  if (typeof repo === 'string') return repo;
  if (repo && typeof repo === 'object' && typeof (repo as { url?: unknown }).url === 'string') {
    return (repo as { url: string }).url;
  }
  return undefined;
}

export const SearchSchema = z.looseObject({
  objects: z.array(
    z.looseObject({
      package: z.looseObject({
        name: z.string(),
        version: lenient(z.string()),
        description: lenient(z.string()),
        keywords: lenient(z.array(z.string())),
        date: lenient(z.string()),
      }),
      score: lenient(
        z.looseObject({
          final: lenient(z.number()),
          detail: lenient(
            z.looseObject({
              quality: lenient(z.number()),
              popularity: lenient(z.number()),
              maintenance: lenient(z.number()),
            }),
          ),
        }),
      ),
    }),
  ),
});
export type SearchResult = z.infer<typeof SearchSchema>['objects'][number];

/** Derived from the full packument's `time` map; the big document itself is never cached. */
export interface Activity {
  created?: string;
  modified?: string;
  latest?: string;
  latestPublished?: string;
  versionCount: number;
  releasesLast12Months: number;
  /** Publish dates for the most recent versions. */
  recent: Record<string, string>;
}

export function licenseOf(v: unknown): string | undefined {
  if (typeof v === 'string') return v;
  if (v && typeof v === 'object' && typeof (v as { type?: unknown }).type === 'string')
    return (v as { type: string }).type;
  return undefined;
}

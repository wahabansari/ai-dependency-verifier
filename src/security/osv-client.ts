import { z } from 'zod';
import { InvalidResponseError } from '../core/errors.js';
import { mapLimit } from '../utils/concurrency.js';
import type { HttpClient } from '../utils/http.js';

export const OSV_BASE = 'https://api.osv.dev';
const BATCH_SIZE = 1000;
const MAX_PAGES = 5;

export interface OsvQuery {
  name: string;
  version: string;
  /** OSV ecosystem; npm when omitted. */
  ecosystem?: string;
}

const BatchResponse = z.object({
  results: z.array(
    z.looseObject({
      vulns: z.array(z.looseObject({ id: z.string(), modified: z.string().optional() })).optional(),
      next_page_token: z.string().optional(),
    }),
  ),
});

const VulnDetail = z.looseObject({
  id: z.string(),
  summary: z.string().optional().catch(undefined),
  details: z.string().optional().catch(undefined),
  aliases: z.array(z.string()).optional().catch(undefined),
  modified: z.string().optional().catch(undefined),
  severity: z
    .array(z.looseObject({ type: z.string(), score: z.string() }))
    .optional()
    .catch(undefined),
  database_specific: z
    .looseObject({ severity: z.string().optional().catch(undefined) })
    .optional()
    .catch(undefined),
  references: z
    .array(z.looseObject({ type: z.string().optional(), url: z.string() }))
    .optional()
    .catch(undefined),
  affected: z
    .array(
      z.looseObject({
        package: z.looseObject({ name: z.string().optional(), ecosystem: z.string().optional() }).optional(),
        ranges: z
          .array(
            z.looseObject({
              type: z.string().optional(),
              events: z.array(z.record(z.string(), z.string())).optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional()
    .catch(undefined),
});
export type OsvVuln = z.infer<typeof VulnDetail>;

export interface OsvBatchResult {
  /** Same order as the input queries; ids of matching advisories. */
  ids: string[][];
  queriedAt: string;
}

export class OsvClient {
  constructor(
    private readonly http: HttpClient,
    private readonly base: string = OSV_BASE,
    private readonly ttlMs: number = 3_600_000,
    private readonly concurrency = 4,
  ) {}

  async queryBatch(queries: OsvQuery[]): Promise<OsvBatchResult> {
    const ids: string[][] = queries.map(() => []);
    for (let start = 0; start < queries.length; start += BATCH_SIZE) {
      const slice = queries.slice(start, start + BATCH_SIZE);
      // Page loop: entries that return next_page_token are re-queried until exhausted.
      let pending = slice.map((q, i) => ({ q, idx: start + i, token: undefined as string | undefined }));
      for (let page = 0; page < MAX_PAGES && pending.length > 0; page++) {
        const body = {
          queries: pending.map(({ q, token }) => ({
            package: { name: q.name, ecosystem: q.ecosystem ?? 'npm' },
            version: q.version,
            ...(token ? { page_token: token } : {}),
          })),
        };
        const key = `osv-batch:${this.base}:${JSON.stringify(body)}`;
        const res = await this.http.json(`${this.base}/v1/querybatch`, {
          method: 'POST',
          body,
          cacheKey: key.length < 4000 ? key : undefined,
          ttlMs: this.ttlMs,
        });
        const parsed = BatchResponse.safeParse(res.data);
        if (!parsed.success)
          throw new InvalidResponseError('OSV returned an unexpected querybatch shape.', parsed.error);
        if (parsed.data.results.length !== pending.length) {
          throw new InvalidResponseError(
            `OSV returned ${parsed.data.results.length} results for ${pending.length} queries.`,
          );
        }
        const next: typeof pending = [];
        parsed.data.results.forEach((r, i) => {
          const p = pending[i]!;
          for (const v of r.vulns ?? []) if (!ids[p.idx]!.includes(v.id)) ids[p.idx]!.push(v.id);
          if (r.next_page_token) next.push({ ...p, token: r.next_page_token });
        });
        pending = next;
      }
    }
    return { ids, queriedAt: new Date().toISOString() };
  }

  async details(vulnIds: string[]): Promise<Map<string, OsvVuln>> {
    const unique = [...new Set(vulnIds)];
    const out = new Map<string, OsvVuln>();
    await mapLimit(unique, this.concurrency, async (id) => {
      const res = await this.http.json(`${this.base}/v1/vulns/${encodeURIComponent(id)}`, {
        cacheKey: `osv-vuln:${this.base}:${id}`,
        ttlMs: this.ttlMs * 6,
      });
      const parsed = VulnDetail.safeParse(res.data);
      if (!parsed.success)
        throw new InvalidResponseError(`OSV returned an unexpected record for ${id}.`, parsed.error);
      out.set(id, parsed.data);
    });
    return out;
  }
}

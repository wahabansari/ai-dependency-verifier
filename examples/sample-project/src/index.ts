import ms from 'ms';
import pc from 'picocolors';
import { z } from 'zod';

export const schema = z.object({ name: z.string() });
export const label = pc.green(String(ms('2 days')));

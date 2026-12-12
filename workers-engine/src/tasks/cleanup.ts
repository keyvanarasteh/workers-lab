import { errorText } from '../edge';
import { defineTask } from '../core/task';
import { sweep } from '../core/ratelimit';
import { sweepUpdates } from '../lib/seen';
import { sweepWeb } from '../web/sessions';
import type { TaskContext } from './queue';

/**
 * Nightly (the 03:00 UTC cron): sweep expired counters, locks, sessions, web sessions and link codes, then
 * run every module's `cleanup`. One module failing is logged; the others still run.
 */
export const cleanup = defineTask<Record<string, never>, TaskContext>('cleanup', async (_input, c, { logger }) => {
  const counts: Record<string, unknown> = {
    ...(await sweep(c.env.DB)),
    ...(await sweepWeb(c.env.DB)),
    seenUpdates: await sweepUpdates(c.env.DB),
  };
  for (const m of c.bot.modules) {
    if (!m.cleanup) continue;
    try {
      const r = await m.cleanup(c);
      if (r) for (const [k, v] of Object.entries(r)) counts[`${m.name}.${k}`] = v;
    } catch (e) {
      logger.warn('module cleanup failed', { module: m.name, error: errorText(e) });
    }
  }
  logger.info('cleanup', counts);
});

import { EndpointError } from 'sdk';
import { rateLimit } from '../lib/engine/ratelimit.js';
import { countRules, getSettings, getStats } from '../lib/storage.js';

export default async function (_input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId) {
    throw new EndpointError('Authentication required', { status: 401 });
  }
  if (!(await rateLimit(`ep:status:${userId}`, 60, 60))) {
    throw new EndpointError('Rate limit exceeded', { status: 429 });
  }

  const [settings, rules, stats24] = await Promise.all([
    getSettings(),
    countRules(),
    getStats(24),
  ]);

  return {
    mode: settings.mode,
    sinkhole: settings.sinkholeMode,
    rules,
    stats24,
  };
}

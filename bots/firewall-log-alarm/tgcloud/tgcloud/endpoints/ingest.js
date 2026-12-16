import { EndpointError } from 'sdk';
import { isAdmin } from '../lib/engine/admin.js';
import { rateLimit } from '../lib/engine/ratelimit.js';
import { UserError } from '../lib/engine/validate.js';
import { ingest } from '../lib/store.js';

// The platform verifies the Mini App's init data first; this checks that the caller is an admin.
export default async function (input, ctx) {
  const userId = ctx.initData?.user?.id;
  if (!(await isAdmin(userId))) throw new EndpointError('Admins only.', { code: 'FORBIDDEN' });
  if (!(await rateLimit(`ingest:${userId}`, 10, 60))) throw new EndpointError('Too many requests.', { code: 'RATE_LIMITED' });
  if (typeof input.text !== 'string' || !input.text.trim()) throw new EndpointError('Paste some log lines.', { code: 'EMPTY' });
  try {
    return await ingest(String(input.sensor ?? 'miniapp').toLowerCase(), input.text);
  } catch (e) {
    if (e instanceof UserError) throw new EndpointError(e.message, { code: 'BAD_INPUT' });
    throw e;
  }
}

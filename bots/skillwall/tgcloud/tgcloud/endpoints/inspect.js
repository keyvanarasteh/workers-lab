import { EndpointError } from 'sdk';
import { rateLimit } from '../lib/engine/ratelimit.js';
import { describe, localeOf } from '../lib/describe.js';
import { inspect } from '../lib/scanner.js';
import { alertAdmins, loadPolicy, recordInspection } from '../lib/store.js';

// The platform verifies the Mini App's init data before this runs: ctx.initData.user is the caller.
export default async function (input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!Number.isSafeInteger(userId) || userId <= 0) {
    throw new EndpointError('Unauthorized', { code: 'UNAUTHORIZED' });
  }
  if (!(await rateLimit(`sw:app:${userId}`, 30, 3600))) {
    throw new EndpointError('Too many requests', { code: 'RATE_LIMITED' });
  }

  const r = inspect(input ?? {}, await loadPolicy());
  if (!r.ok) {
    throw new EndpointError(r.error, { code: r.error, status: r.status });
  }

  const id = await recordInspection(r, 'miniapp', userId);
  if (r.decision === 'BLOCK') {
    await alertAdmins(r, 'miniapp', id, userId);
  }
  // each finding also gets `text`: its detail in the caller's language
  const locale = localeOf(ctx.initData.user.language_code);
  return { id, ...r, findings: r.findings.map((f) => ({ ...f, text: describe(f, locale) })) };
}

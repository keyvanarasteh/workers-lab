import { tasks } from 'sdk';
import { expireGrant, getRequest, nowSec } from '../lib/fe.js';
import { tell } from '../lib/config.js';
import { escapeHtml } from '../lib/engine/format.js';

/** Queued with the grant's length as delay. Delivered early, it queues the rest of the wait. */
export default async function ({ requestId }) {
  const now = nowSec();
  const r = await getRequest(requestId);
  if (!r || r.status !== 'approved' || !r.expiresAt) return;
  if (r.expiresAt > now) return tasks.enqueue('expire', { requestId }, { delay: r.expiresAt - now });
  const ended = await expireGrant(now, requestId);
  if (ended) await tell(ended.requesterId, `⌛ Your access #${ended.id} to <b>${escapeHtml(ended.resource)}</b> has expired and is closed.`);
}

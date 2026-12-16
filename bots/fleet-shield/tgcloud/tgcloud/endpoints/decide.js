import { requireAdmin } from '../lib/engine/admin.js';
import { rateLimit } from '../lib/engine/ratelimit.js';
import { UserError } from '../lib/engine/validate.js';
import { addAllowlist, applyBan, ignoreIp, removeBan } from '../lib/fleet.js';
import { DEFAULT_TTL_SEC } from '../lib/net.js';

export default async function (input = {}, ctx) {
  const userId = ctx.initData.user.id;
  if (!(await rateLimit(`ep:decide:${userId}`, 20, 60))) throw new UserError('Too many requests.');
  await requireAdmin(userId);

  const action = String(input.action ?? '');
  const target = String(input.target ?? '');
  if (!target) throw new UserError('Target IP or CIDR is required.');

  if (action === 'ban') {
    const ttlSec = typeof input.ttlSec === 'number' ? input.ttlSec : DEFAULT_TTL_SEC;
    return {
      ok: true,
      action,
      ...(await applyBan({ target, ttlSec, reason: String(input.reason ?? 'miniapp decision'), actorId: userId })),
    };
  }
  if (action === 'unban') {
    return { ok: true, action, ...(await removeBan({ target, actorId: userId })) };
  }
  if (action === 'allow') {
    return {
      ok: true,
      action,
      ...(await addAllowlist({ cidr: target, note: String(input.note ?? 'miniapp allow'), actorId: userId })),
    };
  }
  if (action === 'ignore') {
    return { ok: true, action, ...(await ignoreIp({ ip: target, actorId: userId })) };
  }
  throw new UserError('Unknown action.');
}

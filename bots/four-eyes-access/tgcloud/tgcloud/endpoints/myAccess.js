import { isActive, myRequests, nowSec } from '../lib/fe.js';

// The platform verifies the Mini App's init data first: ctx.initData.user is the caller, never the input.
export default async function (_input, ctx) {
  const now = nowSec();
  const rows = await myRequests(ctx.initData.user.id, 20);
  const view = (r) => ({ id: r.id, resource: r.resource, minutes: r.minutes, status: r.status, expiresAt: r.expiresAt });
  return {
    active: rows.filter((r) => isActive(r, now)).map(view),
    pending: rows.filter((r) => r.status === 'pending').map(view),
    history: rows.filter((r) => r.status !== 'pending' && !isActive(r, now)).slice(0, 10).map(view),
  };
}

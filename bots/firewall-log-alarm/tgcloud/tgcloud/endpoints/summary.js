import { EndpointError } from 'sdk';
import { isAdmin } from '../lib/engine/admin.js';
import { now, openIncidents, summary } from '../lib/store.js';

// Admin-only dashboard data for the Mini App: 24-hour totals and the open incidents.
export default async function (_input, ctx) {
  if (!(await isAdmin(ctx.initData?.user?.id))) throw new EndpointError('Admins only.', { code: 'FORBIDDEN' });
  const s = await summary(now() - 86400);
  const open = (await openIncidents(10)).map(({ id, kind, severity, src, dport, hits, status }) => ({ id, kind, severity, src, dport, hits, status }));
  return { ...s, incidents: open };
}

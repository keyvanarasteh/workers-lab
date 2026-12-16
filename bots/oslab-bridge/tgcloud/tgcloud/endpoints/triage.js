import { EndpointError } from 'sdk';
import { applyTriage } from '../lib/config.js';
import { isAdmin } from '../lib/engine/admin.js';

export default async function (input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) {
    throw new EndpointError('Admins only.');
  }
  const runId = typeof input?.runId === 'string' ? input.runId.trim() : '';
  const action = typeof input?.action === 'string' ? input.action.trim() : '';
  if (!runId || !['ack', 'crit', 'del'].includes(action)) {
    throw new EndpointError('Invalid triage parameters.');
  }
  const res = await applyTriage(runId, action, userId);
  if (!res.ok) throw new EndpointError(res.reason);
  return res;
}

import { EndpointError } from 'sdk';
import { isAdmin } from '../lib/engine/admin.js';
import { runDomainAudit } from '../lib/config.js';

export default async function (input = {}, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) throw new EndpointError('Admins only.');
  try {
    return await runDomainAudit(userId, input.domain);
  } catch (err) {
    throw new EndpointError(err.message);
  }
}

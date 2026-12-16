import { EndpointError } from 'sdk';
import { getAllowedScope, listRuns } from '../lib/config.js';
import { isAdmin } from '../lib/engine/admin.js';

export default async function (input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) {
    throw new EndpointError('Admins only.');
  }
  const scope = await getAllowedScope();
  const highOnly = Boolean(input?.highOnly);
  const items = await listRuns(20, highOnly);
  return { scope, highOnly, runs: items };
}

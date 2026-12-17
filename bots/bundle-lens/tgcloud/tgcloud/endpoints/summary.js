import { EndpointError } from 'sdk';
import { isAdmin } from '../lib/engine/admin.js';
import { getSummaryStats } from '../lib/scanner.js';

export default async function (_input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) {
    throw new EndpointError('Admins only.', { code: 'FORBIDDEN' });
  }
  return getSummaryStats(10);
}

import { EndpointError } from 'sdk';
import { isAdmin } from '../lib/engine/admin.js';
import { normalizeSpecName } from '../lib/auditor.js';
import { buildReportForSpec } from '../lib/store.js';

export default async function (input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) {
    throw new EndpointError('Admins only.');
  }
  try {
    const specName = normalizeSpecName(input?.name ?? '');
    const rep = await buildReportForSpec(userId, specName);
    if (!rep) throw new EndpointError(`No audit snapshots found for "${specName}".`);
    return rep;
  } catch (e) {
    if (e instanceof EndpointError) throw e;
    throw new EndpointError(e?.message || 'Report generation failed.');
  }
}

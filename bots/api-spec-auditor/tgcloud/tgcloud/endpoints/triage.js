import { EndpointError } from 'sdk';
import { isAdmin } from '../lib/engine/admin.js';
import { deleteFinding, updateFindingStatus, VALID_STATUSES } from '../lib/store.js';

export default async function (input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) {
    throw new EndpointError('Admins only.');
  }
  const id = String(input?.id ?? '').trim();
  if (!id) throw new EndpointError('Missing finding id.');
  if (input?.action === 'delete') {
    const ok = await deleteFinding(userId, id);
    if (!ok) throw new EndpointError('Finding not found.');
    return { deleted: id };
  }
  const status = String(input?.status ?? '');
  if (!VALID_STATUSES.has(status)) throw new EndpointError('Invalid status.');
  const updated = await updateFindingStatus(userId, id, status);
  if (!updated) throw new EndpointError('Finding not found.');
  return { id, status };
}

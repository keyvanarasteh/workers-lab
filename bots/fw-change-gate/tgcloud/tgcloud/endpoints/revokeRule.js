import { requireAdmin } from '../lib/engine/admin.js';
import { revokeChangeRequest } from '../lib/store.js';

export default async function (input, ctx) {
  const userId = ctx?.initData?.user?.id;
  await requireAdmin(userId);
  const id = String(input?.id ?? '').trim();
  const reason = String(input?.reason ?? 'Revoked from Mini App').trim();
  return revokeChangeRequest(userId, id, reason);
}

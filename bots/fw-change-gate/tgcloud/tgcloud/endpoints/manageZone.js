import { requireAdmin } from '../lib/engine/admin.js';
import { deleteZone, upsertZone } from '../lib/store.js';

export default async function (input, ctx) {
  const userId = ctx?.initData?.user?.id;
  await requireAdmin(userId);
  if (String(input?.op ?? 'add') === 'delete') {
    return { deleted: await deleteZone(userId, String(input?.name ?? '')) };
  }
  return { zone: await upsertZone(userId, String(input?.name ?? ''), String(input?.cidr ?? ''), String(input?.trust ?? 'edge')) };
}

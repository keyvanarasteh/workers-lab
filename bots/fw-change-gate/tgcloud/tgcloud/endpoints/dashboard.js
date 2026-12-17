import { requireAdmin } from '../lib/engine/admin.js';
import { listAuditLogs, listExpiringSoon, listRequests, listZones } from '../lib/store.js';

export default async function (_input, ctx) {
  const userId = ctx?.initData?.user?.id;
  await requireAdmin(userId);
  const [zones, pending, active, expiring, audit] = await Promise.all([
    listZones(),
    listRequests(['pending'], 20),
    listRequests(['active'], 20),
    listExpiringSoon(4 * 3600),
    listAuditLogs(15),
  ]);
  return { adminId: userId, zones, pending, active, expiring, audit };
}

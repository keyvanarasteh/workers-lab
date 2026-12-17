import { requireAdmin } from '../lib/engine/admin.js';
import { buildReport } from '../lib/store.js';

export default async function (input, ctx) {
  const userId = ctx?.initData?.user?.id;
  await requireAdmin(userId);
  const id = String(input?.id ?? '').trim();
  return buildReport(id);
}

import { requireAdmin } from '../lib/engine/admin.js';
import { decideChangeRequest } from '../lib/store.js';

export default async function (input, ctx) {
  const userId = ctx?.initData?.user?.id;
  await requireAdmin(userId);
  const id = String(input?.id ?? '').trim();
  const decision = String(input?.decision ?? '').trim() === 'reject' ? 'reject' : 'approve';
  const note = String(input?.note ?? '').trim();
  return decideChangeRequest(userId, id, decision, note);
}

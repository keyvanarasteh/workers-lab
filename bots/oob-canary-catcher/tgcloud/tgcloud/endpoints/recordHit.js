import { requireAdmin } from '../lib/engine/admin.js';
import { recordInteraction } from '../lib/config.js';

export default async function recordHit(input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId) return { error: 'Unauthorized' };
  await requireAdmin(userId);

  const res = await recordInteraction({
    tokenId: input?.tokenId,
    method: input?.method || 'GET',
    sourceTag: input?.sourceTag || 'miniapp-lab-check',
    note: input?.note || '',
    actorId: userId,
  });
  return { ok: true, hitId: res.hitId };
}

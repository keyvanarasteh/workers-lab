import { db } from 'sdk';
import { desc, eq } from 'sdk/db';
import { items, transfers } from '../schema.js';
import { isAdmin } from '../lib/engine/admin.js';

// The platform verifies the Mini App's init data before this runs: ctx.initData.user is the caller.
// Admins only; anyone else gets nothing back but a refusal.
export default async function (input, ctx) {
  const userId = ctx.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) return { error: 'admins_only' };
  const rows = await db.select().from(items).orderBy(desc(items.createdAt)).limit(20).all();
  const pending = (await db.select().from(transfers).where(eq(transfers.toUser, userId)).all())
    .filter((t) => t.expiresAt >= Math.floor(Date.now() / 1000)).length;
  return {
    items: rows.map(({ id, code, target, label, holder, createdAt }) => ({ id, code, target, label, holder, createdAt })),
    pendingTransfers: pending,
  };
}

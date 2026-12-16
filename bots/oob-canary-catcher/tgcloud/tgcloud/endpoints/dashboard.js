import { db } from 'sdk';
import { desc, eq } from 'sdk/db';
import { oobHits, oobScopes, oobTokens } from '../schema.js';
import { requireAdmin } from '../lib/engine/admin.js';

export default async function dashboard(_input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId) return { error: 'Unauthorized' };
  await requireAdmin(userId);

  const scopes = await db.select().from(oobScopes).where(eq(oobScopes.chatId, userId)).all();
  const tokens = await db.select().from(oobTokens).where(eq(oobTokens.chatId, userId)).orderBy(desc(oobTokens.createdAt)).limit(20).all();
  const hits = await db.select().from(oobHits).where(eq(oobHits.chatId, userId)).orderBy(desc(oobHits.createdAt)).limit(20).all();

  return {
    scopes: scopes.map((s) => ({ target: s.target, kind: s.kind })),
    tokens: tokens.map((t) => ({
      tokenId: t.tokenId,
      kind: t.kind,
      label: t.label,
      scopeTarget: t.scopeTarget,
      active: t.active,
      hitCount: t.hitCount,
    })),
    hits: hits.map((h) => ({
      id: h.id,
      tokenId: h.tokenId,
      method: h.method,
      sourceTag: h.sourceTag,
      createdAt: h.createdAt,
    })),
  };
}

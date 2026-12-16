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

  const tokenSummaries = [];
  for (const t of tokens) {
    const liveHitCount = await db.$count(oobHits, eq(oobHits.tokenId, t.tokenId));
    tokenSummaries.push({
      tokenId: t.tokenId,
      kind: t.kind,
      label: t.label,
      scopeTarget: t.scopeTarget,
      active: t.active,
      hitCount: liveHitCount,
    });
  }

  return {
    scopes: scopes.map((s) => ({ target: s.target, kind: s.kind })),
    tokens: tokenSummaries,
    hits: hits.map((h) => ({
      id: h.id,
      tokenId: h.tokenId,
      method: h.method,
      sourceTag: h.sourceTag,
      createdAt: h.createdAt,
    })),
  };
}

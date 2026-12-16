import { db, tasks } from 'sdk';
import { eq } from 'sdk/db';
import { oobHits, oobTokens } from '../schema.js';
import { drainBridgeForChat } from '../lib/config.js';

/**
 * Scheduled bridge drainer & outbox sweeper:
 * 1. Pulls external unauthenticated HTTP callbacks captured by the paired public Worker `/c/:tokenId` route.
 * 2. Re-enqueues any persisted `oob_hits` with `alerted === 0` so transient delivery failures recover reliably.
 */
export default async function pollCatcher() {
  const activeTokens = await db.select().from(oobTokens).where(eq(oobTokens.active, 1)).limit(40).all();
  const owners = new Set(activeTokens.map((t) => t.chatId));
  for (const chatId of owners) {
    await drainBridgeForChat(chatId);
  }

  const unalerted = await db.select().from(oobHits).where(eq(oobHits.alerted, 0)).limit(20).all();
  for (const hit of unalerted) {
    const tok = await db.select().from(oobTokens).where(eq(oobTokens.tokenId, hit.tokenId)).get();
    await tasks.enqueue('notifyHit', {
      chatId: hit.chatId,
      hitId: hit.id,
      tokenId: hit.tokenId,
      kind: tok?.kind || 'oob_url',
      scopeTarget: tok?.scopeTarget || '-',
      method: hit.method,
      sourceTag: hit.sourceTag,
      attempt: 1,
    });
  }
}

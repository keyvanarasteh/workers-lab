import { db } from 'sdk';
import { eq, lt } from 'sdk/db';
import { blockedIps, users } from '../schema.js';

export default async function () {
  const ts = Math.floor(Date.now() / 1000);
  await db.delete(users).where(lt(users.seenAt, ts - 180 * 86_400)).run();
  const allRules = await db.select().from(blockedIps).all();
  for (const r of allRules) {
    if (r.expiresAt > 0 && r.expiresAt <= ts) {
      await db.delete(blockedIps).where(eq(blockedIps.id, r.id)).run();
    }
  }
}

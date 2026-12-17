import { db } from 'sdk';
import { eq, lt } from 'sdk/db';
import { egressDecisions, egressQuarantine, egressRules } from '../schema.js';
import { nowSec } from '../lib/config.js';

export default async function () {
  const now = nowSec();
  const cutoff = now - 14 * 86_400;
  await db.delete(egressQuarantine).where(lt(egressQuarantine.expiresAt, now)).run();
  await db.delete(egressDecisions).where(lt(egressDecisions.createdAt, cutoff)).run();
  const expiredRules = (await db.select().from(egressRules).all()).filter((r) => r.expiresAt != null && r.expiresAt <= now);
  for (const r of expiredRules) {
    await db.delete(egressRules).where(eq(egressRules.domain, r.domain)).run();
  }
}

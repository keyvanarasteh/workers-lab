import { db } from 'sdk';
import { eq, lt } from 'sdk/db';
import { audit, custody, items, transfers } from '../schema.js';

const KEEP_SEC = 90 * 86_400;

// Daily retention: evidence past 90 days goes with its WHOLE chain (also links added later), audit rows older
// than 90 days, expired transfer requests. There are no transactions here, so each item is removed first and its
// links right after: a run that stops in between leaves only links no item points to (never an item without its
// chain), and the next run finds them by their genesis link, which is as old as the item was.
export default async function () {
  const now = Math.floor(Date.now() / 1000);
  const before = now - KEEP_SEC;
  for (const i of await db.select().from(items).where(lt(items.createdAt, before)).all()) {
    await db.delete(items).where(eq(items.id, i.id)).run();
    await db.delete(custody).where(eq(custody.evidenceId, i.id)).run();
  }
  const leftovers = (await db.select().from(custody).where(lt(custody.at, before)).all()).filter((l) => l.seq === 1);
  for (const g of leftovers) {
    if (!(await db.select().from(items).where(eq(items.id, g.evidenceId)).get())) {
      await db.delete(custody).where(eq(custody.evidenceId, g.evidenceId)).run();
    }
  }
  await db.delete(audit).where(lt(audit.at, before)).run();
  await db.delete(transfers).where(lt(transfers.expiresAt, now)).run();
}

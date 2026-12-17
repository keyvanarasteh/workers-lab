import { db } from 'sdk';
import { eq, lt } from 'sdk/db';
import { events, findings } from '../schema.js';

const KEEP_SEC = 180 * 86_400;

/** Schedule, daily: the audit trail and closed findings are kept for 180 days. */
export default async function () {
  const cutoff = Math.floor(Date.now() / 1000) - KEEP_SEC;
  await db.delete(events).where(lt(events.at, cutoff)).run();
  const old = (await db.select().from(findings).where(lt(findings.updatedAt, cutoff)).all())
    .filter((f) => f.status === 'patched' || f.status === 'na');
  // open and acknowledged findings stay however old they are
  for (const f of old) await db.delete(findings).where(eq(findings.id, f.id)).run();
}

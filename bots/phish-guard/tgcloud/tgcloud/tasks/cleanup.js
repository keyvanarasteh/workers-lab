import { db } from 'sdk';
import { eq, lt } from 'sdk/db';
import { checks, reports } from '../schema.js';

const KEEP_SEC = 30 * 86_400;

// Daily retention: checks older than 30 days; decided reports older than 30 days.
export default async function () {
  const before = Math.floor(Date.now() / 1000) - KEEP_SEC;
  await db.delete(checks).where(lt(checks.at, before)).run();
  for (const r of await db.select().from(reports).where(lt(reports.at, before)).all()) {
    if (r.status !== 'open') await db.delete(reports).where(eq(reports.id, r.id)).run();
  }
}

import { db } from 'sdk';
import { eq } from 'sdk/db';
import { domains, postureLogs } from '../schema.js';

export default async function getPostureSummary(_input, { initData }) {
  const userId = initData?.user?.id;
  if (!userId) return { domains: [], logs: [] };
  const [userDomains, userLogs] = await Promise.all([
    db.select().from(domains).where(eq(domains.userId, userId)).all(),
    db.select().from(postureLogs).where(eq(postureLogs.userId, userId)).all(),
  ]);
  return { domains: userDomains, logs: userLogs };
}

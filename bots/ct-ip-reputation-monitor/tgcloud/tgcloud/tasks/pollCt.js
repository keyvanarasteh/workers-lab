import { db } from 'sdk';
import { ctDomains } from '../schema.js';
import { syncDomain } from '../lib/config.js';

export default async function pollCt() {
  const rows = await db.select().from(ctDomains).limit(20).all();
  for (const row of rows) {
    try {
      await syncDomain(row.chatId, row.rootDomain);
    } catch {
      // Keep polling other allow-listed domains if one fetch fails.
    }
  }
}

import { db } from 'sdk';
import { ctDomains } from '../schema.js';
import { syncDomain } from '../lib/config.js';

export default async function pollCt() {
  const rows = await db.select().from(ctDomains).all();
  for (const row of rows) {
    try {
      await syncDomain(row.chatId, row.rootDomain);
    } catch (error) {
      console.error('ct-ip-reputation-monitor scheduled domain poll failed', {
        chatId: row.chatId, rootDomain: row.rootDomain, error: String(error),
      });
    }
  }
}

import { db, tasks } from 'sdk';
import { ctDomains } from '../schema.js';
import { syncDomain } from '../lib/config.js';

const BATCH_SIZE = 10;

export default async function pollCt(input = {}) {
  const rows = await db.select().from(ctDomains).all();
  const offset = Math.max(0, Number(input?.offset) || 0);
  const batch = rows.slice(offset, offset + BATCH_SIZE);
  for (const row of batch) {
    try {
      await syncDomain(row.chatId, row.rootDomain);
    } catch (error) {
      console.error('ct-ip-reputation-monitor scheduled domain poll failed', {
        chatId: row.chatId, rootDomain: row.rootDomain, error: String(error),
      });
    }
  }
  if (offset + batch.length < rows.length) {
    await tasks.enqueue('pollCt', { offset: offset + BATCH_SIZE });
  }
}

import { db } from 'sdk';
import { eq } from 'sdk/db';
import { findings } from '../schema.js';
import { send } from '../lib/engine/bot.js';
import { view } from '../lib/store.js';
import { today } from '../lib/triage.js';

/** Schedule, daily: remind chats that have open findings past CISA's remediation due date. */
export default async function () {
  const d = today();
  const counts = new Map();
  for (const status of ['open', 'ack']) {
    const rows = await db.select().from(findings).where(eq(findings.status, status)).all();
    for (const { finding, adv } of await view(rows)) {
      if (adv.dueDate && adv.dueDate < d) counts.set(finding.chatId, (counts.get(finding.chatId) ?? 0) + 1);
    }
  }
  for (const [chatId, n] of [...counts].slice(0, 20)) {
    try {
      await send(chatId, `⏰ <b>${n} open findings are past their CISA due date.</b> /findings`);
    } catch (e) {
      console.warn('digest failed', e.code);
    }
  }
}

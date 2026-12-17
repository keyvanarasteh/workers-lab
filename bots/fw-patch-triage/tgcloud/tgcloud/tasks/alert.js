import { db, tasks } from 'sdk';
import { asc, eq } from 'sdk/db';
import { findings } from '../schema.js';
import { send } from '../lib/engine/bot.js';
import { inlineKeyboard } from '../lib/engine/keyboard.js';
import { markAlerted, minCvssOf, view } from '../lib/store.js';
import { findingLine, passesThreshold, triageButtons } from '../lib/triage.js';

const BATCH = 20;

/**
 * Send findings not alerted yet, at most BATCH per run, then queue itself again. A finding under the
 * chat's CVSS threshold is marked alerted without a message (it stays in /findings).
 */
export default async function () {
  const rows = await db.select().from(findings).where(eq(findings.alerted, 0)).orderBy(asc(findings.chatId)).limit(BATCH).all();
  const thresholds = new Map();
  for (const v of await view(rows)) {
    const chatId = v.finding.chatId;
    if (!thresholds.has(chatId)) thresholds.set(chatId, await minCvssOf(chatId));
    if (passesThreshold(v.adv.cvss, thresholds.get(chatId))) {
      try {
        await send(chatId, `🚨 <b>New KEV vulnerability affecting your inventory</b>\n\n${findingLine(v)}`, {
          reply_markup: inlineKeyboard([triageButtons(v.finding.id)]),
        });
      } catch (e) {
        const wait = e.parameters?.retry_after;
        // flood control: this finding stays unalerted and the task runs again later
        if (wait) return tasks.enqueue('alert', {}, { delay: wait });
        console.warn('alert failed', e.code); // e.g. the bot was removed from the chat: do not retry
      }
    }
    await markAlerted(v.finding);
  }
  // findings whose asset or advisory is gone are closed too, so the loop always ends
  for (const r of rows) if (r.alerted === 0) await markAlerted(r);
  if (rows.length === BATCH) await tasks.enqueue('alert', {});
}

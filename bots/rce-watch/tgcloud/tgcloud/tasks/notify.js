import { db, tasks } from 'sdk';
import { asc, gt, inArray } from 'sdk/db';
import { advisories, subscriptions } from '../schema.js';
import { send } from '../lib/engine/bot.js';
import { advisoryText } from '../lib/feed.js';

const BATCH = 25;

/**
 * One batch of subscribed chats per run, then the task queues itself for the next: a run may only
 * queue 10 tasks, and a task is never retried by the platform.
 */
export default async function ({ ids, cursor }) {
  const items = await db.select().from(advisories).where(inArray(advisories.id, ids)).all();
  let query = db.select().from(subscriptions);
  if (cursor !== undefined) query = query.where(gt(subscriptions.chatId, cursor));
  const chats = await query.orderBy(asc(subscriptions.chatId)).limit(BATCH).all();

  let done = cursor;
  for (const chat of chats) {
    const wanted = items.filter((a) => a.cvss >= chat.minCvss);
    if (wanted.length) {
      try {
        await send(chat.chatId, wanted.map(advisoryText).slice(0, 10).join('\n\n'));
      } catch (e) {
        const wait = e.parameters?.retry_after;
        // flood control: continue from this same chat later
        if (wait) return tasks.enqueue('notify', { ids, ...(done === undefined ? {} : { cursor: done }) }, { delay: wait });
        console.warn('alert failed', e.code); // e.g. the bot was removed from the chat
      }
    }
    done = chat.chatId;
  }
  if (chats.length === BATCH) await tasks.enqueue('notify', { ids, cursor: done });
}

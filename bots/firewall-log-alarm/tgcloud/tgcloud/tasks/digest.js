import { tasks } from 'sdk';
import { send } from '../lib/engine/bot.js';
import { now, subscribedChats, summary, summaryText } from '../lib/store.js';

const BATCH = 25;

/** Scheduled daily (see tgcloud.jsonc): the 24-hour summary to every subscribed chat, one batch per run. */
export default async function ({ cursor } = {}) {
  const text = `📊 <b>Daily firewall digest</b>\n\n${summaryText(await summary(now() - 86400))}`;
  const list = await subscribedChats(cursor, BATCH);
  let done = cursor;
  for (const chat of list) {
    try {
      await send(chat.chatId, text);
    } catch (e) {
      const wait = e.parameters?.retry_after;
      if (wait) return tasks.enqueue('digest', done === undefined ? {} : { cursor: done }, { delay: wait });
      console.warn('digest failed', e.code);
    }
    done = chat.chatId;
  }
  if (list.length === BATCH) await tasks.enqueue('digest', { cursor: done });
}

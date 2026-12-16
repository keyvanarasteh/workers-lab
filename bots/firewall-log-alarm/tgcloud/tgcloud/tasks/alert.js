import { tasks } from 'sdk';
import { send } from '../lib/engine/bot.js';
import { alertButtons, alertText, getIncident, settings, subscribedChats } from '../lib/store.js';

const BATCH = 25;

/** One incident to one batch of subscribed chats, then itself again with a cursor. Never retried by the platform. */
export default async function ({ id, cursor }) {
  const inc = await getIncident(Number(id));
  if (!inc || inc.status !== 'open') return; // handled before the task ran
  const { windowSec } = await settings();
  const list = await subscribedChats(cursor, BATCH);
  let done = cursor;
  for (const chat of list) {
    try {
      await send(chat.chatId, alertText(inc, windowSec), { reply_markup: alertButtons(inc.id) });
    } catch (e) {
      const wait = e.parameters?.retry_after;
      if (wait) return tasks.enqueue('alert', { id, ...(done === undefined ? {} : { cursor: done }) }, { delay: wait });
      console.warn('alert failed', e.code);
    }
    done = chat.chatId;
  }
  if (list.length === BATCH) await tasks.enqueue('alert', { id, cursor: done });
}

import { kv, tasks } from 'sdk';
import { ADMIN_KEY, normalizeIds } from '../lib/engine/admin.js';
import { send } from '../lib/engine/bot.js';
import { buildDigestHtml } from '../lib/fleet.js';

const BATCH = 8;

export default async function (input = {}) {
  const admins = normalizeIds(await kv.get(ADMIN_KEY)).sort((a, b) => a - b);
  if (!admins.length) return;
  const cursor = input.cursor;
  const batch = admins.filter((id) => cursor === undefined || id > cursor).slice(0, BATCH);
  if (!batch.length) return;

  const text = await buildDigestHtml();
  let last = cursor;
  for (const chatId of batch) {
    try {
      await send(chatId, text);
    } catch (e) {
      const wait = e?.parameters?.retry_after;
      if (wait) {
        await tasks.enqueue('digest', last === undefined ? {} : { cursor: last }, { delay: wait });
        return;
      }
      console.warn('digest send failed', chatId);
    }
    last = chatId;
  }
  if (batch.length === BATCH) await tasks.enqueue('digest', { cursor: last });
}

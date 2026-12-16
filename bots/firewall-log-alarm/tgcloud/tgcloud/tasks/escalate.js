import { kv } from 'sdk';
import { ADMIN_KEY, normalizeIds } from '../lib/engine/admin.js';
import { send } from '../lib/engine/bot.js';
import { alertText, getIncident, now, settings, transition } from '../lib/store.js';

/**
 * Sends an incident nobody acknowledged to every admin's private chat. Queued with a delay when the
 * incident opens; `force` is the Escalate button, which also works on an already escalated incident.
 */
export async function escalateOne(id, force = false) {
  const inc = await getIncident(id);
  if (!inc) return false;
  if (inc.status === 'open') {
    if (!(await transition(id, 'escalated', ['open']))) return false;
  } else if (!(force && inc.status === 'escalated')) {
    return false;
  }
  const { windowSec } = await settings();
  const minutes = Math.max(1, Math.round((now() - inc.createdAt) / 60));
  const text = `⏫ <b>Escalation #${id}</b>: nobody acknowledged it for ${minutes} minutes.\n\n${alertText(inc, windowSec)}`;
  for (const adminId of normalizeIds(await kv.get(ADMIN_KEY)).slice(0, 25)) {
    try {
      await send(adminId, text);
    } catch (e) {
      console.warn('escalation failed', e.code); // the admin never opened a private chat with the bot
    }
  }
  return true;
}

export default async function ({ ids = [] }) {
  for (const id of ids.slice(0, 10)) await escalateOne(Number(id));
}

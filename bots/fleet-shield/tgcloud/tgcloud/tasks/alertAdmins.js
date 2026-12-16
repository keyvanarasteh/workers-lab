import { kv, tasks } from 'sdk';
import { ADMIN_KEY, normalizeIds } from '../lib/engine/admin.js';
import { send } from '../lib/engine/bot.js';
import { escapeHtml } from '../lib/engine/format.js';
import { inlineKeyboard } from '../lib/engine/keyboard.js';

const BATCH = 8;

export default async function (input = {}) {
  const { ip, servers = [], hits = 0, cursor } = input;
  if (!ip) return;
  const admins = normalizeIds(await kv.get(ADMIN_KEY)).sort((a, b) => a - b);
  if (!admins.length) return;

  const batch = admins.filter((id) => cursor === undefined || id > cursor).slice(0, BATCH);
  if (!batch.length) return;

  const text =
    '<b>🚨 Cross-Server Attack Correlated</b>\n' +
    `IP: <code>${escapeHtml(ip)}</code>\n` +
    `Servers (${servers.length}): <code>${escapeHtml(servers.join(', '))}</code>\n` +
    `Events (24h): <b>${Number(hits)}</b>`;

  const reply_markup = inlineKeyboard([
    [
      { text: '🌍 Ban everywhere 24h', data: `ban24:${ip}` },
      { text: '⏳ 7 days', data: `ban7d:${ip}` },
    ],
    [
      { text: '✅ Ignore', data: `ign:${ip}` },
      { text: '🛡 Allow-list', data: `alw:${ip}` },
    ],
  ]);

  let last = cursor;
  for (const chatId of batch) {
    try {
      await send(chatId, text, { reply_markup });
    } catch (e) {
      const wait = e?.parameters?.retry_after;
      if (wait) {
        await tasks.enqueue(
          'alertAdmins',
          { ip, servers, hits, ...(last === undefined ? {} : { cursor: last }) },
          { delay: wait },
        );
        return;
      }
      console.warn('alertAdmins send failed', chatId);
    }
    last = chatId;
  }
  if (batch.length === BATCH) await tasks.enqueue('alertAdmins', { ip, servers, hits, cursor: last });
}

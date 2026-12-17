import { escapeHtml } from '../lib/engine/format.js';
import { inlineKeyboard } from '../lib/engine/keyboard.js';
import { send } from '../lib/engine/bot.js';
import { adminIds } from '../lib/config.js';

// Queue task: a user report goes to every admin with Block / Ignore buttons.
export default async function (input) {
  const id = String(input?.id ?? '');
  const host = String(input?.host ?? '');
  if (!/^[0-9a-f]{12}$/.test(id) || !host) return;
  const text = `🚩 <b>Yeni oltalama bildirimi</b>\nAlan adı: <code>${escapeHtml(host)}</code>\nBildiren: <code>${Number(input?.by) || 0}</code>`;
  const markup = inlineKeyboard([[{ text: '⛔ Kara listeye al', data: `pg:b:${id}` }, { text: 'Yoksay', data: `pg:i:${id}` }]]);
  for (const admin of await adminIds()) await send(admin, text, { reply_markup: markup }).catch(() => null);
}

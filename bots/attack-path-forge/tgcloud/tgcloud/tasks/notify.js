import { kv } from 'sdk';
import { ADMIN_KEY, normalizeIds } from '../lib/engine/admin.js';
import { send } from '../lib/engine/bot.js';
import { escapeHtml } from '../lib/engine/format.js';

export default async function notify(input = {}) {
  if (!input.edgeId || !input.src || !input.dst) return { sent: 0 };
  const admins = normalizeIds(await kv.get(ADMIN_KEY));
  if (!admins.length) return { sent: 0 };

  const text =
    `<b>Attack Path Alert</b> (<code>${escapeHtml(input.edgeId)}</code>)\n` +
    `<code>${escapeHtml(input.src)}</code> → <code>${escapeHtml(input.dst)}</code>\n` +
    `<b>${escapeHtml(input.technique ?? '')}</b> (${escapeHtml(input.tactic ?? '')}) | Severity: <b>${escapeHtml(input.severity ?? 'high')}</b>\n` +
    `Max chain depth: <b>${Number(input.chainDepth) || 1} hop(s)</b>` +
    (input.note ? `\nNote: ${escapeHtml(input.note)}` : '');

  let sent = 0;
  for (const chatId of admins) {
    try {
      await send(chatId, text);
      sent += 1;
    } catch {
      // Skip unreachable admin chat without failing the rest
    }
  }
  return { sent };
}

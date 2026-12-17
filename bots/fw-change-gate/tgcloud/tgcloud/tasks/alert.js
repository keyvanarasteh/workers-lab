import { api, BotApiError } from 'sdk';
import { escapeHtml } from '../lib/engine/format.js';
import { getAdminIds } from '../lib/store.js';

export default async function (input) {
  const payload = input ?? {};
  if (!payload.requestId) return;
  const admins = await getAdminIds();
  if (!admins.length) return;

  const badge =
    payload.type === 'expired' ? 'TTL EXPIRED — ROLLBACK REQUIRED'
      : payload.type === 'expiring_soon' ? 'TTL EXPIRING SOON'
        : payload.type === 'revoked' ? 'RULE REVOKED'
          : `HIGH/CRITICAL PROPOSAL (${payload.severity})`;

  const text =
    `<b>[FCG] ${escapeHtml(badge)}</b>\n` +
    `ID: <code>${escapeHtml(payload.requestId)}</code>\n` +
    `${escapeHtml(payload.summary)}` +
    (payload.ufwRollback ? `\n\n<b>Rollback CLI:</b>\n<code>${escapeHtml(payload.ufwRollback)}</code>` : '');

  for (const chatId of admins.slice(0, 10)) {
    try {
      await api.sendMessage({ chat_id: chatId, text, parse_mode: 'HTML', link_preview_options: { is_disabled: true } });
    } catch (err) {
      if (err instanceof BotApiError) {
        console.log('tgcloud alert skipped', chatId, err.message);
      } else {
        throw err;
      }
    }
  }
}

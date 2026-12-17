import { kv } from 'sdk';
import { ADMIN_KEY, normalizeIds } from '../lib/engine/admin.js';
import { send } from '../lib/engine/bot.js';
import { escapeHtml } from '../lib/engine/format.js';
import { inlineKeyboard } from '../lib/engine/keyboard.js';

const ALERT_BATCH_LIMIT = 25;

export default async function (input) {
  const payload = input ?? {};
  const alertId = Number(payload.alertId);
  if (!payload.domain || !Number.isInteger(alertId) || alertId < 1) return;

  const admins = normalizeIds(await kv.get(ADMIN_KEY)).slice(0, ALERT_BATCH_LIMIT);
  if (!admins.length) return;

  const text = [
    `<b>DoH Guard Alert #${alertId}</b>`,
    `Domain: <code>${escapeHtml(payload.domain)}</code>`,
    `Type: <code>${escapeHtml(payload.qtype ?? 'A')}</code> · Decision: <b>${escapeHtml(payload.decision ?? 'SINKHOLE')}</b>`,
    `Category: <code>${escapeHtml(payload.category ?? 'custom')}</code>`,
  ].join('\n');

  const reply_markup = inlineKeyboard([
    [
      { text: 'Allow', data: `doh:allow:${alertId}` },
      { text: 'Lockdown', data: `doh:lock:${alertId}` },
      { text: 'Ack', data: `doh:ack:${alertId}` },
    ],
  ]);

  for (const chatId of admins) {
    try {
      await send(chatId, text, { reply_markup });
    } catch (e) {
      console.warn('tgcloud alert send failed', chatId, e?.message ?? String(e));
    }
  }
}

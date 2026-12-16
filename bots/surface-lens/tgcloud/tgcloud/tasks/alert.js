import { kv } from 'sdk';
import { ADMIN_KEY, normalizeIds } from '../lib/engine/admin.js';
import { send } from '../lib/engine/bot.js';
import { escapeHtml } from '../lib/engine/format.js';
import { inlineKeyboard } from '../lib/engine/keyboard.js';

export default async function (input = {}) {
  if (!input.target) return;
  const admins = normalizeIds(await kv.get(ADMIN_KEY));
  if (!admins.length) return;

  const text =
    `<b>🚨 In-Scope Posture Drift — ${escapeHtml(input.target)}</b>\n` +
    `Score: <b>${input.score ?? 0}/100 (${escapeHtml(input.grade ?? 'F')})</b>\n` +
    `Top finding: ${escapeHtml(input.topFinding ?? 'Review confidential findings')}`;

  const extra = input.findingId
    ? {
        reply_markup: inlineKeyboard([[
          { text: 'Confirm', data: `sl:st:confirmed:${input.findingId}` },
          { text: 'False Positive', data: `sl:st:fp:${input.findingId}` },
          { text: 'Resolved', data: `sl:st:resolved:${input.findingId}` },
        ]]),
      }
    : {};

  for (const chatId of admins) {
    await send(chatId, text, extra);
  }
}

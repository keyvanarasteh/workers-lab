import { api, db } from 'sdk';
import { egressAlerts } from '../schema.js';
import { actionKeyboard, COST_BUDGET } from '../lib/config.js';
import { escapeHtml } from '../lib/engine/format.js';

export default async function (input) {
  if (!input?.decisionId) return;
  const chats = await db.select().from(egressAlerts).limit(25).all();
  if (!chats.length) return;

  const text =
    `🚨 <b>Egress Gate Alert</b> (<code>${escapeHtml(input.decisionId)}</code>)\n` +
    `• <b>Client:</b> <code>${escapeHtml(input.clientId)}</code>${input.quarantined ? ' 🔒 <b>AUTO-QUARANTINED</b>' : ''}\n` +
    `• <b>Host:</b> <code>${escapeHtml(input.host)}</code>\n` +
    `• <b>Reason:</b> <code>${escapeHtml(input.reason)}</code>\n` +
    `• <b>Entropy / Exfil:</b> <code>${Number(input.entropy ?? 0).toFixed(2)}</code> bits · <code>${input.exfilScore}/100</code>\n` +
    `• <b>15m Cost:</b> <code>${input.windowCost}/${COST_BUDGET}</code>`;

  const reply_markup = actionKeyboard(input.decisionId);
  for (const row of chats) {
    try {
      await api.sendMessage({ chat_id: row.chatId, text, parse_mode: 'HTML', reply_markup });
    } catch {
      // ignore unreachable chats
    }
  }
}

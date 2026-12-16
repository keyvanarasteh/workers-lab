import { api, db } from 'sdk';
import { eq } from 'sdk/db';
import { oobHits } from '../schema.js';
import { escapeHtml } from '../lib/engine/format.js';
import { inlineKeyboard } from '../lib/engine/keyboard.js';

export default async function notifyHit(input) {
  if (!input || !input.chatId || !input.tokenId) return;
  if (input.hitId) {
    const exists = await db.select().from(oobHits).where(eq(oobHits.id, input.hitId)).get();
    if (!exists) return;
  }

  const text =
    `<b>OOB Interaction Captured</b>\n` +
    `Token: <code>${escapeHtml(input.tokenId)}</code> (${escapeHtml(input.kind || 'oob_url')})\n` +
    `Scope: <code>${escapeHtml(input.scopeTarget || '-')}</code>\n` +
    `Method: <code>${escapeHtml(input.method || 'GET')}</code>\n` +
    `Source: <code>${escapeHtml(input.sourceTag || 'lab-agent')}</code>`;

  await api.sendMessage({
    chat_id: input.chatId,
    text,
    parse_mode: 'HTML',
    reply_markup: inlineKeyboard([
      [
        { text: 'Inspect', data: `oob:hit:${input.hitId}` },
        { text: 'Revoke', data: `oob:revoke:${input.tokenId}` },
      ],
    ]),
  });
}

import { api, db, tasks } from 'sdk';
import { eq } from 'sdk/db';
import { oobHits } from '../schema.js';
import { escapeHtml } from '../lib/engine/format.js';
import { inlineKeyboard } from '../lib/engine/keyboard.js';

const MAX_ALERT_ATTEMPTS = 3;

export default async function notifyHit(input) {
  if (!input || !input.chatId || !input.tokenId) return;
  let row = null;
  if (input.hitId) {
    row = await db.select().from(oobHits).where(eq(oobHits.id, input.hitId)).get();
    if (!row || row.alerted === 1) return;
  }

  const text =
    `<b>OOB Interaction Captured</b>\n` +
    `Token: <code>${escapeHtml(input.tokenId)}</code> (${escapeHtml(input.kind || 'oob_url')})\n` +
    `Scope: <code>${escapeHtml(input.scopeTarget || '-')}</code>\n` +
    `Method: <code>${escapeHtml(input.method || 'GET')}</code>\n` +
    `Source: <code>${escapeHtml(input.sourceTag || 'lab-agent')}</code>`;

  const attempt = Number(input.attempt || 1);
  try {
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
    if (row) {
      await db.insert(oobHits).values({ ...row, alerted: 1 }).onConflictDoUpdate({ target: oobHits.id, set: { alerted: 1 } }).run();
    }
  } catch (err) {
    const retryAfter = Number(err?.parameters?.retry_after || 0);
    if (retryAfter > 0) {
      await tasks.enqueue('notifyHit', { ...input, attempt }, { delay: retryAfter });
      return;
    }
    if (attempt < MAX_ALERT_ATTEMPTS) {
      await tasks.enqueue('notifyHit', { ...input, attempt: attempt + 1 }, { delay: attempt * 5 });
      return;
    }
    throw err;
  }
}

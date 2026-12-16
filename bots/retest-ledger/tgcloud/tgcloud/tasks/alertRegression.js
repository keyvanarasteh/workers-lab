import { kv, tasks } from 'sdk';
import { ADMIN_KEY, normalizeIds } from '../lib/engine/admin.js';
import { send } from '../lib/engine/bot.js';
import { escapeHtml } from '../lib/engine/format.js';

const BATCH = 8;

export default async function (input = {}) {
  const { id, title, severity, url, detail, hash, cursor } = input;
  if (!id || !url) return;
  const admins = normalizeIds(await kv.get(ADMIN_KEY)).sort((a, b) => a - b);
  if (!admins.length) return;

  const batch = admins.filter((aid) => cursor === undefined || aid > cursor).slice(0, BATCH);
  if (!batch.length) return;

  const text =
    `<b>🚨 Security Regression Detected (${escapeHtml(id)})</b>\n` +
    `Finding: <b>${escapeHtml(title)}</b> (${escapeHtml(severity)})\n` +
    `Target: <code>${escapeHtml(url)}</code>\n` +
    `Detail: ${escapeHtml(detail)}\n` +
    `SHA-256: <code>${escapeHtml(String(hash ?? '').slice(0, 16))}…</code>`;

  let last = cursor;
  for (const chatId of batch) {
    try {
      await send(chatId, text);
    } catch (e) {
      const wait = e?.parameters?.retry_after;
      if (wait) {
        await tasks.enqueue(
          'alertRegression',
          { id, title, severity, url, detail, hash, ...(last === undefined ? {} : { cursor: last }) },
          { delay: wait },
        );
        return;
      }
      console.warn('alertRegression send failed', chatId);
    }
    last = chatId;
  }
  if (batch.length === BATCH) {
    await tasks.enqueue('alertRegression', { id, title, severity, url, detail, hash, cursor: last });
  }
}

import { kv } from 'sdk';
import { ADMIN_KEY, normalizeIds } from '../lib/engine/admin.js';
import { send } from '../lib/engine/bot.js';
import { escapeHtml } from '../lib/engine/format.js';

export default async function (input) {
  if (!input?.specName) return;
  const adminIds = normalizeIds(await kv.get(ADMIN_KEY));
  if (!adminIds.length) return;

  const lines = [
    `🛡️ <b>API Spec Auditor Alert — ${escapeHtml(input.specName)}</b>`,
    `SHA-256: <code>${escapeHtml(String(input.specHash ?? '').slice(0, 12))}</code>`,
    `🔴 Critical: <b>${Number(input.critical ?? 0)}</b> · 🟠 High: <b>${Number(input.high ?? 0)}</b>`,
  ];
  if (Array.isArray(input.addedUnauthenticated) && input.addedUnauthenticated.length) {
    lines.push(
      `🚨 New unauthenticated endpoints: ${input.addedUnauthenticated.slice(0, 5).map((e) => `<code>${escapeHtml(e)}</code>`).join(', ')}`,
    );
  }
  if (Array.isArray(input.removedAuth) && input.removedAuth.length) {
    lines.push(
      `🚨 Auth removed on: ${input.removedAuth.slice(0, 5).map((e) => `<code>${escapeHtml(e)}</code>`).join(', ')}`,
    );
  }
  const text = lines.join('\n');
  for (const chatId of adminIds) {
    try {
      await send(chatId, text);
    } catch {
      // At-most-once delivery: never throw to abort remaining admin alerts.
    }
  }
}

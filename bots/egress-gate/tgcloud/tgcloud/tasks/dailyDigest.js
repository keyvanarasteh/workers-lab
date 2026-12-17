import { api, db } from 'sdk';
import { gt } from 'sdk/db';
import { egressAlerts, egressDecisions, egressQuarantine } from '../schema.js';
import { nowSec } from '../lib/config.js';
import { escapeHtml } from '../lib/engine/format.js';

export default async function () {
  const now = nowSec();
  const since = now - 86_400;
  const recent = await db.select().from(egressDecisions).where(gt(egressDecisions.createdAt, since)).all();
  const activeQuarantines = await db.select().from(egressQuarantine).where(gt(egressQuarantine.expiresAt, now)).all();
  const chats = await db.select().from(egressAlerts).limit(25).all();
  if (!chats.length) return;

  const blocked = recent.filter((d) => d.verdict === 'block');
  const maxExfil = recent.reduce((m, d) => Math.max(m, d.exfilScore), 0);
  const counts = new Map();
  for (const d of blocked) counts.set(d.host, (counts.get(d.host) ?? 0) + 1);
  const top = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  const topLines = top.length
    ? top.map(([host, hits]) => `  • <code>${escapeHtml(host)}</code> (${hits})`).join('\n')
    : '  • None';

  const text =
    `📊 <b>Egress Gate — 24h Digest</b>\n` +
    `• Checks: <b>${recent.length}</b> (Blocked: <b>${blocked.length}</b>, Allowed: <b>${recent.length - blocked.length}</b>)\n` +
    `• Peak Exfil Score: <b>${maxExfil}/100</b>\n` +
    `• Active Quarantines: <b>${activeQuarantines.length}</b>\n` +
    `• Top Blocked Hosts:\n${topLines}`;

  for (const row of chats) {
    try {
      await api.sendMessage({ chat_id: row.chatId, text, parse_mode: 'HTML' });
    } catch {
      // ignore unreachable chats
    }
  }
}

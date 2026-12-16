import { db } from 'sdk';
import { eq } from 'sdk/db';
import { domains, postureLogs, users } from '../schema.js';
import { requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';

const now = () => Math.floor(Date.now() / 1000);
const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function cleanDomain(raw) {
  const d = String(raw ?? '').trim().toLowerCase().replace(/\.$/, '');
  if (!d || d === 'localhost' || d.endsWith('.local') || /^\d+\.\d+\.\d+\.\d+$/.test(d) || !DOMAIN_RE.test(d)) return null;
  return d;
}

export const commands = {
  ping: {
    description: 'Check that the bot is alive',
    run: ({ message, reply }) => reply(`Alive: <b>${escapeHtml(message.from.first_name)}</b>`),
  },
  allow: {
    description: 'Manage allow-listed domains',
    run: async ({ message, args, reply }) => {
      await requireAdmin(message.from.id);
      const [action = 'list', raw = ''] = String(args ?? '').trim().split(/\s+/);
      const userId = message.from.id;
      if (action === 'list') {
        const rows = await db.select().from(domains).where(eq(domains.userId, userId)).all();
        return reply(rows.length ? `<b>Allow-list:</b>\n${rows.map((r) => escapeHtml(r.domain)).join('\n')}` : 'Allow-list is empty.');
      }
      const d = cleanDomain(raw);
      if (!d) return reply('Invalid or non-public domain.');
      if (action === 'add') {
        const ex = await db.select().from(domains).where(eq(domains.userId, userId)).all();
        if (!ex.some((r) => r.domain === d)) await db.insert(domains).values({ userId, domain: d, addedAt: now() }).run();
        return reply(`Added: <b>${escapeHtml(d)}</b>`);
      }
      if (action === 'remove') {
        const rows = await db.select().from(domains).where(eq(domains.userId, userId)).all();
        for (const r of rows.filter((x) => x.domain === d)) await db.delete(domains).where(eq(domains.id, r.id)).run();
        return reply(`Removed: <b>${escapeHtml(d)}</b>`);
      }
      return reply('Usage: /allow add|list|remove [domain]');
    },
  },
  posture: {
    description: 'Check DoH DNS and HTTP security headers for allow-listed domain',
    run: async ({ message, args, reply }) => {
      const userId = message.from.id;
      await requireAdmin(userId);
      const d = cleanDomain(args);
      if (!d) return reply('Invalid or non-public domain.');
      const rows = await db.select().from(domains).where(eq(domains.userId, userId)).all();
      if (!rows.some((r) => r.domain === d)) return reply('Allow-list is empty or domain is not allow-listed.');
      const [doh, head] = await Promise.all([
        fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(d)}&type=A`, { headers: { Accept: 'application/dns-json' } }),
        fetch(`https://${d}/`, { method: 'HEAD', redirect: 'manual' }),
      ]);
      const dohJson = doh.ok ? await doh.json() : {};
      const aCount = dohJson.Answer?.length ?? 0;
      const hdrs = ['strict-transport-security', 'content-security-policy', 'x-frame-options'].filter((h) => head.headers.get(h));
      const grade = hdrs.length === 3 ? 'A' : hdrs.length === 2 ? 'B' : hdrs.length === 1 ? 'C' : 'F';
      const dnsSummary = `A:${aCount}`;
      await db.insert(postureLogs).values({ userId, domain: d, hdrGrade: grade, dnsSummary, checkedAt: now() }).run();
      return reply(`<b>Posture (${escapeHtml(d)}):</b> Grade <b>${grade}</b>, ${dnsSummary}`);
    },
  },
};

export const bot = createBot({
  title: 'WRK-03 Domain Posture',
  commands,
  privacyLines: ['Stores your allow-listed domains and posture check logs; cleared by /forget.'],
  forgetHooks: [
    (userId) => db.delete(postureLogs).where(eq(postureLogs.userId, userId)).run(),
    (userId) => db.delete(domains).where(eq(domains.userId, userId)).run(),
    (userId) => db.delete(users).where(eq(users.userId, userId)).run(),
  ],
  onMessage: async ({ from }) => {
    const row = { firstName: from.first_name ?? null, seenAt: now() };
    await db.insert(users).values({ userId: from.id, ...row }).onConflictDoUpdate({ target: users.userId, set: row }).run();
  },
});

import { db } from 'sdk';
import { eq } from 'sdk/db';
import { findings, scopes, users } from '../schema.js';
import { requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';

const now = () => Math.floor(Date.now() / 1000);
const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function normalizeDomain(raw) {
  const d = String(raw ?? '').trim().toLowerCase().replace(/\.$/, '');
  if (!d || d === 'localhost' || d.endsWith('.local') || d.endsWith('.internal') || /^\d+\.\d+\.\d+\.\d+$/.test(d) || !DOMAIN_RE.test(d)) {
    return null;
  }
  return d;
}

export function inScope(domain, allowed) {
  if (!allowed.length) return false;
  return allowed.some((a) => domain === a || domain.endsWith(`.${a}`));
}

async function dohCheck(domain, type) {
  const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}`, {
    headers: { Accept: 'application/dns-json' },
  });
  if (!res.ok) return {};
  return res.json();
}

export const commands = {
  ping: {
    description: 'Check that the bot is alive',
    run: ({ message, reply }) => reply(`Alive: <b>${escapeHtml(message.from.first_name)}</b>`),
  },
  roe: {
    description: 'Show Rules of Engagement',
    run: ({ reply }) => reply('<b>Rules of Engagement (WPT-03)</b>\nFail-closed scope allow-list; passive DoH/OSV lookups only; /forget wipes all data.'),
  },
  scope: {
    description: 'Manage authorized scope allow-list',
    run: async ({ message, args, reply }) => {
      await requireAdmin(message.from.id);
      const [action = 'list', rawTarget = ''] = String(args ?? '').trim().split(/\s+/);
      const userId = message.from.id;
      if (action === 'list') {
        const rows = await db.select().from(scopes).where(eq(scopes.userId, userId)).all();
        return reply(rows.length ? `<b>Scope:</b>\n${rows.map((r) => escapeHtml(r.domain)).join('\n')}` : 'Scope allow-list is empty.');
      }
      const domain = normalizeDomain(rawTarget);
      if (!domain) return reply('Invalid or non-public domain.');
      if (action === 'add') {
        const existing = await db.select().from(scopes).where(eq(scopes.userId, userId)).all();
        if (!existing.some((r) => r.domain === domain)) await db.insert(scopes).values({ userId, domain, addedAt: now() }).run();
        return reply(`Added to scope: <b>${escapeHtml(domain)}</b>`);
      }
      if (action === 'remove') {
        const rows = await db.select().from(scopes).where(eq(scopes.userId, userId)).all();
        for (const r of rows.filter((x) => x.domain === domain)) await db.delete(scopes).where(eq(scopes.id, r.id)).run();
        return reply(`Removed from scope: <b>${escapeHtml(domain)}</b>`);
      }
      return reply('Usage: /scope add|list|remove [domain]');
    },
  },
  dns: {
    description: 'Run scope-gated passive DoH DNS posture check',
    run: async ({ message, args, reply }) => {
      const userId = message.from.id;
      await requireAdmin(userId);
      const domain = normalizeDomain(args);
      if (!domain) return reply('Invalid or non-public domain.');
      const rows = await db.select().from(scopes).where(eq(scopes.userId, userId)).all();
      const allowed = rows.map((r) => r.domain);
      if (!allowed.length) return reply('Scope allow-list is empty (fail-closed). Use /scope add example.com first.');
      if (!inScope(domain, allowed)) return reply(`Out of scope: ${escapeHtml(domain)}`);
      const [txt, dmarc, caa] = await Promise.all([
        dohCheck(domain, 'TXT'),
        dohCheck(`_dmarc.${domain}`, 'TXT'),
        dohCheck(domain, 'CAA'),
      ]);
      const spfOk = (txt.Answer ?? []).some((a) => String(a.data ?? '').toLowerCase().includes('v=spf1'));
      const dmarcOk = (dmarc.Answer ?? []).some((a) => String(a.data ?? '').toLowerCase().includes('v=dmarc1'));
      const caaOk = (caa.Answer?.length ?? 0) > 0;
      const summary = `SPF:${spfOk ? 'ok' : 'no'} DMARC:${dmarcOk ? 'ok' : 'no'} CAA:${caaOk ? 'ok' : 'no'}`;
      await db.insert(findings).values({ userId, domain, kind: 'dns', summary, createdAt: now() }).run();
      return reply(`<b>DNS Posture (${escapeHtml(domain)}):</b> ${escapeHtml(summary)}`);
    },
  },
  osv: {
    description: 'Query OSV.dev for known package advisories',
    run: async ({ message, args, reply }) => {
      await requireAdmin(message.from.id);
      const [ecosystem = '', pkg = '', version = ''] = String(args ?? '').trim().split(/\s+/);
      if (!ecosystem || !pkg || !version) return reply('Usage: /osv npm express 4.17.1');
      const res = await fetch('https://api.osv.dev/v1/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ package: { name: pkg, ecosystem }, version }),
      });
      if (!res.ok) return reply(`OSV.dev error (${res.status}).`);
      const data = await res.json();
      const ids = (data.vulns ?? []).map((v) => v.id).filter(Boolean).slice(0, 10);
      return reply(`<b>OSV ${escapeHtml(ecosystem)}/${escapeHtml(pkg)}@${escapeHtml(version)}:</b> ${ids.length ? ids.map(escapeHtml).join(', ') : 'none'}`);
    },
  },
};

export const bot = createBot({
  title: 'WPT-03 Passive Recon',
  commands,
  privacyLines: ['Stores your authorized scope domains and passive DNS summaries; deleted by /forget.'],
  forgetHooks: [
    (userId) => db.delete(findings).where(eq(findings.userId, userId)).run(),
    (userId) => db.delete(scopes).where(eq(scopes.userId, userId)).run(),
    (userId) => db.delete(users).where(eq(users.userId, userId)).run(),
  ],
  onMessage: async ({ from }) => {
    const row = { firstName: from.first_name ?? null, seenAt: now() };
    await db.insert(users).values({ userId: from.id, ...row }).onConflictDoUpdate({ target: users.userId, set: row }).run();
  },
});

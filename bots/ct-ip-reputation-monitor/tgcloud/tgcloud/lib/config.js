import { cache, db, fetch as tgFetch, tasks } from 'sdk';
import { desc, eq } from 'sdk/db';
import { ctDomains, ctIpLookups, ctIpQuotas, ctSubdomains } from '../schema.js';
import { requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import { makeId, normalizeRootDomain, parseCrtShEntries, parseRdapResponse, utcDayKey, validatePublicIp } from './ct.js';

export const DAILY_IP_QUOTA = 20;
const nowSec = () => Math.floor(Date.now() / 1000);
const ownerLocks = new Map();
async function withOwnerLock(ownerId, operation) {
  const previous = ownerLocks.get(ownerId) || Promise.resolve();
  let release;
  const current = new Promise((resolve) => { release = resolve; });
  const tail = previous.then(() => current);
  ownerLocks.set(ownerId, tail);
  await previous;
  try {
    return await operation();
  } finally {
    release();
    if (ownerLocks.get(ownerId) === tail) ownerLocks.delete(ownerId);
  }
}
function stableSubdomainId(chatId, rootDomain, subdomain) {
  const input = `${chatId}:${rootDomain}:${subdomain}`;
  let a = 0x811c9dc5, b = 0x85ebca77, c = 0xc2b2ae3d, d = 0x27d4eb2f;
  for (let i = 0; i < input.length; i++) {
    const n = input.charCodeAt(i);
    a = Math.imul(a ^ n, 0x01000193); b = Math.imul(b ^ n, 0xc2b2ae3d);
    c = Math.imul(c ^ n, 0x85ebca77); d = Math.imul(d ^ n, 0x27d4eb2f);
  }
  return [a,b,c,d].map((x) => (x >>> 0).toString(16).padStart(8, '0')).join('');
}


export async function wipeUser(chatId) {
  return withOwnerLock(chatId, async () => {
    await db.delete(ctSubdomains).where(eq(ctSubdomains.ownerId, chatId)).run();
    await db.delete(ctSubdomains).where(eq(ctSubdomains.chatId, chatId)).run();
    await db.delete(ctDomains).where(eq(ctDomains.ownerId, chatId)).run();
    await db.delete(ctDomains).where(eq(ctDomains.chatId, chatId)).run();
    await db.delete(ctIpLookups).where(eq(ctIpLookups.userId, chatId)).run();
    await db.delete(ctIpQuotas).where(eq(ctIpQuotas.userId, chatId)).run();
  });
}

export async function syncDomain(chatId, rootDomain) {
  const res = await tgFetch(`https://crt.sh/?q=%25.${encodeURIComponent(rootDomain)}&output=json`, {
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) return { total: 0, added: [] };
  const payload = await res.json();
  const entries = parseCrtShEntries(payload, rootDomain, 40);
  const initialDomain = await db.select().from(ctDomains).where(eq(ctDomains.id, `${chatId}:${rootDomain}`)).get();
  if (!initialDomain) return { total: entries.length, added: [] };
  return withOwnerLock(initialDomain.ownerId, async () => {
    const domain = await db.select().from(ctDomains).where(eq(ctDomains.id, `${chatId}:${rootDomain}`)).get();
    if (!domain) return { total: entries.length, added: [] };
    const existing = await db.select().from(ctSubdomains).where(eq(ctSubdomains.chatId, chatId)).all();
    const seen = new Set(existing.filter((e) => e.rootDomain === rootDomain).map((e) => e.subdomain));
    const added = [];
    const addedIds = [];
    const now = nowSec();

    for (const item of entries) {
      if (seen.has(item.subdomain)) continue;
      const id = stableSubdomainId(chatId, rootDomain, item.subdomain);
      try {
        await db.insert(ctSubdomains).values({ id, chatId, ownerId: domain.ownerId, rootDomain, subdomain: item.subdomain, issuer: item.issuer, status: 'new', firstSeenAt: now }).run();
        seen.add(item.subdomain);
        added.push(item.subdomain);
        addedIds.push(id);
      } catch (error) {
        if (!/unique|constraint/i.test(String(error))) throw error;
      }
    }

    if (added.length) {
      for (let i = 0; i < added.length; i += 10) await tasks.enqueue('notifySubdomains', { chatId, rootDomain, subdomains: added.slice(i, i + 10), ids: addedIds.slice(i, i + 10) });
    }
    return { total: entries.length, added };
  });
}

export const commands = {
  domain: {
    description: 'Manage allow-listed root domains (add/del/list, admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      const parts = args.trim().split(/\s+/).filter(Boolean);
      const action = (parts[0] || 'list').toLowerCase();

      if (action === 'list') {
        const list = await db.select().from(ctDomains).where(eq(ctDomains.chatId, chatId)).all();
        if (!list.length) return reply('Allowed root domain list is empty (fail-closed). Add one with /domain add &lt;domain&gt;.');
        return reply(`<b>Allow-Listed Root Domains</b>\n\n${list.map((d) => `• <code>${escapeHtml(d.rootDomain)}</code>`).join('\n')}`);
      }

      if (action === 'add' && parts[1]) {
        const domain = normalizeRootDomain(parts[1]);
        if (!domain) throw new UserError('Invalid or private root domain.');
        const id = `${chatId}:${domain}`;
        await db.insert(ctDomains).values({ id, chatId, ownerId: userId, rootDomain: domain, createdAt: nowSec() })
          .onConflictDoUpdate({ target: ctDomains.id, set: { rootDomain: domain } })
          .run();
        return reply(`Added allow-listed root domain: <code>${escapeHtml(domain)}</code>`);
      }

      if (action === 'del' && parts[1]) {
        const domain = normalizeRootDomain(parts[1]);
        if (!domain) throw new UserError('Invalid root domain.');
        await db.delete(ctDomains).where(eq(ctDomains.id, `${chatId}:${domain}`)).run();
        return reply(`Removed root domain: <code>${escapeHtml(domain)}</code>`);
      }

      throw new UserError('Usage: /domain add <root-domain> | /domain del <root-domain> | /domain list');
    },
  },
  scan: {
    description: 'Run CT poll for an allow-listed domain (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      const list = await db.select().from(ctDomains).where(eq(ctDomains.chatId, chatId)).all();
      const allowed = list.map((d) => d.rootDomain);
      if (!allowed.length) throw new UserError('Allowed root domain list is empty (fail-closed).');
      const target = args.trim() ? normalizeRootDomain(args.trim()) : allowed[0];
      if (!target || !allowed.includes(target)) {
        throw new UserError(`Refused (fail-closed): ${args.trim()} is not in the allow-listed domains.`);
      }
      const { total, added } = await syncDomain(chatId, target);
      return reply(`<b>CT Poll Complete</b> (<code>${escapeHtml(target)}</code>)\nTotal unique: ${total}\nNewly discovered: ${added.length}`);
    },
  },
  subdomains: {
    description: 'List discovered CT subdomains',
    run: async ({ chatId, reply }) => {
      const list = await db.select().from(ctSubdomains).where(eq(ctSubdomains.chatId, chatId)).orderBy(desc(ctSubdomains.firstSeenAt)).limit(8).all();
      if (!list.length) return reply('No subdomains discovered yet.');
      const lines = list.map((s) => `• <code>${escapeHtml(s.subdomain)}</code> [${escapeHtml(s.status)}]`);
      const kb = list.slice(0, 4).map((s) => [
        { text: `Ack ${s.subdomain.slice(0, 14)}`, data: `ct:ack:${s.id}` },
        { text: `Flag ${s.subdomain.slice(0, 14)}`, data: `ct:flag:${s.id}` },
      ]);
      await reply(`<b>Discovered Subdomains (CT)</b>\n\n${lines.join('\n')}`, { reply_markup: inlineKeyboard(kb) });
    },
  },
  ip: {
    description: 'Quota-enforced public IPv4/IPv6 reputation lookup',
    run: async ({ userId, args, reply }) => {
      const raw = args.trim();
      if (!raw) throw new UserError('Usage: /ip <public-ipv4-or-ipv6>');
      const check = validatePublicIp(raw);
      if (check.error) throw new UserError(check.error);

      const quotaKey = `${userId}:${utcDayKey()}`;
      const previousQuota = await db.select().from(ctIpQuotas).where(eq(ctIpQuotas.id, quotaKey)).get();
      const used = Number(previousQuota?.count || 0) + 1;
      if (used > DAILY_IP_QUOTA) throw new UserError(`Daily IP lookup quota exceeded (${DAILY_IP_QUOTA}/day).`);
      await db.insert(ctIpQuotas).values({ id: quotaKey, userId, dayKey: utcDayKey(), count: used })
        .onConflictDoUpdate({ target: ctIpQuotas.id, set: { count: used } }).run();
      if (used > DAILY_IP_QUOTA) {
        throw new UserError(`Daily IP lookup quota exceeded (${DAILY_IP_QUOTA}/day).`);
      }

      const cacheKey = `ct:ip:${check.ip.replace(/[^a-z0-9.:-]/g, '_')}`;
      let report = await cache.get(cacheKey);
      let cached = Boolean(report);
      if (!report) {
        let res;
        try {
          res = await tgFetch(`https://rdap.org/ip/${encodeURIComponent(check.ip)}`, {
            headers: { Accept: 'application/rdap+json, application/json' },
          });
        } catch (error) {
          await db.insert(ctIpQuotas).values({ id: quotaKey, userId, dayKey: utcDayKey(), count: used - 1 })
            .onConflictDoUpdate({ target: ctIpQuotas.id, set: { count: used - 1 } }).run();
          throw error;
        }
        if (!res.ok) {
          await db.insert(ctIpQuotas).values({ id: quotaKey, userId, dayKey: utcDayKey(), count: used - 1 })
            .onConflictDoUpdate({ target: ctIpQuotas.id, set: { count: used - 1 } }).run();
          throw new Error(`RDAP request failed: HTTP ${res.status}`);
        }
        const data = await res.json();
        report = parseRdapResponse(check.ip, check.version, data);
        try { if (!(await cache.get(cacheKey))) await cache.set(cacheKey, report, { ttl: 21_600 }); } catch { /* cache is optional */ }
      }

      await db.insert(ctIpLookups).values({
        id: makeId(16),
        userId,
        ip: report.ip,
        version: report.version,
        verdict: report.verdict,
        org: report.org,
        country: report.country,
        createdAt: nowSec(),
      }).run();

      await reply(
        `<b>IP Reputation Report</b>\n` +
        `IP: <code>${escapeHtml(report.ip)}</code> (IPv${report.version})\n` +
        `Verdict: <b>${escapeHtml(report.verdict.toUpperCase())}</b>${cached ? ' (cached)' : ''}\n` +
        `Org: ${escapeHtml(report.org)} | Country: ${escapeHtml(report.country)}\n` +
        `Quota left today: ${Math.max(0, DAILY_IP_QUOTA - used)}/${DAILY_IP_QUOTA}`,
      );
    },
  },
  quota: {
    description: 'Check daily IP lookup quota',
    run: async ({ userId, reply }) => {
      const quotaKey = `${userId}:${utcDayKey()}`;
      const quota = await db.select().from(ctIpQuotas).where(eq(ctIpQuotas.id, quotaKey)).get();
      const used = Number(quota?.count || 0);
      return reply(`Daily IP lookup quota: <b>${used}/${DAILY_IP_QUOTA}</b> (remaining: ${Math.max(0, DAILY_IP_QUOTA - used)}).`);
    },
  },
};

export const bot = createBot({
  title: 'CT Subdomain & IP Monitor',
  commands,
  privacyLines: [
    'Stores only allow-listed root domains, discovered subdomains, and 7-day public IP lookup summaries.',
  ],
  forgetHooks: [wipeUser],
  callbacks: {
    'ct:ack:': async ({ userId, chatId, rest, reply }) => {
      await requireAdmin(userId);
      const row = await db.select().from(ctSubdomains).where(eq(ctSubdomains.id, rest)).get();
      if (!row || row.chatId !== chatId) return reply('Subdomain entry not found.');
      await db.insert(ctSubdomains).values({ ...row, status: 'acked' })
        .onConflictDoUpdate({ target: ctSubdomains.id, set: { status: 'acked' } })
        .run();
      await reply(`Marked <code>${escapeHtml(row.subdomain)}</code> as <b>acked</b>.`);
    },
    'ct:flag:': async ({ userId, chatId, rest, reply }) => {
      await requireAdmin(userId);
      const row = await db.select().from(ctSubdomains).where(eq(ctSubdomains.id, rest)).get();
      if (!row || row.chatId !== chatId) return reply('Subdomain entry not found.');
      await db.insert(ctSubdomains).values({ ...row, status: 'flagged' })
        .onConflictDoUpdate({ target: ctSubdomains.id, set: { status: 'flagged' } }).run();
      await reply(`Flagged <code>${escapeHtml(row.subdomain)}</code> for review.`);
    },
  },
});

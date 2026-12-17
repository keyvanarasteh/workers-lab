import {
  defineEndpoint, defineModule, escapeHtml, guarded, inlineKeyboard, isGlobalAdmin, list, log,
  nowSec, ownerOnly, TelegramError, UserError,
  type BotContext, type EndpointContext, type TaskContext,
} from '@workers-lab/engine';
import {
  fetchCtSubdomains, lookupPublicIpReputation, normalizeRootDomain, utcDayKey, validatePublicIp,
  type IpReputationReport,
} from './ct';
import { en, tr } from './locales';

export const DAILY_IP_QUOTA = 20;
const IP_CACHE_TTL_SEC = 6 * 3600;
const IP_CACHE_PREFIX = 'ct:ip:';
const RETENTION_SEC = 7 * 86_400;

export interface CtAlertPayload {
  chatId: number;
  rootDomain: string;
  rootDomainId?: number;
  subdomains: string[];
}

async function tryPutCache(cache: KVNamespace, key: string, value: string, ttl: number): Promise<void> {
  try {
    await cache.put(key, value, { expirationTtl: ttl });
  } catch (err) {
    log('warn', 'ct-ip-reputation-monitor kv put skipped', { key, error: String(err) });
  }
}

async function readCachedIp(cache: KVNamespace, ip: string): Promise<IpReputationReport | null> {
  try {
    const raw = await cache.get(`${IP_CACHE_PREFIX}${ip}`);
    return raw ? (JSON.parse(raw) as IpReputationReport) : null;
  } catch {
    return null;
  }
}

export async function consumeDailyIpQuota(db: D1Database, userId: number, day = utcDayKey()): Promise<{ used: number; remaining: number }> {
  const row = await db.prepare('INSERT INTO ct_ip_quotas (user_id, day_key, count) VALUES (?, ?, 1) ON CONFLICT(user_id, day_key) DO UPDATE SET count = count + 1 WHERE count < ? RETURNING count').bind(userId, day, DAILY_IP_QUOTA).first<{ count: number }>();
  if (!row) throw new UserError(`Daily IP lookup quota exceeded (${DAILY_IP_QUOTA}/day). Resets at 00:00 UTC.`);
  const used = Number(row.count);
  return { used, remaining: Math.max(0, DAILY_IP_QUOTA - used) };
}

export async function refundDailyIpQuota(db: D1Database, userId: number, day: string): Promise<void> {
  await db.prepare('UPDATE ct_ip_quotas SET count = MAX(0, count - 1) WHERE user_id = ? AND day_key = ?').bind(userId, day).run();
}

export async function syncDomainCt(
  c: { env: { DB: D1Database; TASKS?: Queue }; enqueue?: BotContext['enqueue'] },
  chatId: number,
  rootDomain: string,
): Promise<{ total: number; added: string[] }> {
  const entries = await fetchCtSubdomains(rootDomain, 40);
  if (!entries.length) return { total: 0, added: [] };
  const root = await c.env.DB.prepare('SELECT id, owner_user_id FROM ct_domains WHERE chat_id = ? AND root_domain = ?').bind(chatId, rootDomain).first<{ id: number; owner_user_id: number }>();
  if (!root) return { total: entries.length, added: [] };
  const now = nowSec();
  const added: string[] = [];
  for (let offset = 0; offset < entries.length; offset += 10) {
    const batch = entries.slice(offset, offset + 10);
    const selects = batch.map(() => 'SELECT ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM ct_domains WHERE chat_id = ? AND root_domain = ? AND owner_user_id = ?)').join(' UNION ALL ');
    const binds = batch.flatMap((item) => [
      chatId, root.owner_user_id, rootDomain, item.subdomain, item.issuer, 'new', now,
      chatId, rootDomain, root.owner_user_id,
    ]);
    const inserted = await c.env.DB.prepare(
      `INSERT OR IGNORE INTO ct_subdomains (chat_id, owner_user_id, root_domain, subdomain, issuer, status, first_seen_at) ${selects} RETURNING subdomain`,
    ).bind(...binds).all<{ subdomain: string }>();
    added.push(...inserted.results.map((row) => row.subdomain));
  }
  for (let i = 0; i < added.length; i += 10) {
    const payload: CtAlertPayload = { chatId, rootDomain, rootDomainId: root?.id, subdomains: added.slice(i, i + 10) };
    if (c.enqueue) await c.enqueue('ct_alert', payload);
    else if (c.env.TASKS) await c.env.TASKS.send({ name: 'ct_alert', input: payload, enqueuedAt: now });
    else throw new Error('CT alert queue is not configured');
  }
  return { total: entries.length, added };
}

/** Scheduled CT log polling (0 0/12 * * *). Fail-closed: if ct_domains is empty, does nothing. */
export async function pollCtLogs(c: BotContext): Promise<void> {
  const { results } = await c.env.DB
    .prepare('SELECT chat_id, root_domain FROM ct_domains ORDER BY created_at ASC')
    .all<{ chat_id: number; root_domain: string }>();
  for (const row of results) {
    await c.enqueue('ct_poll_domain', { chatId: row.chat_id, rootDomain: row.root_domain });
  }
}

export async function sendCtAlert(input: unknown, c: TaskContext): Promise<void> {
  const payload = (input ?? {}) as Partial<CtAlertPayload>;
  if (!payload.chatId || !payload.rootDomain || !Array.isArray(payload.subdomains) || !payload.subdomains.length) return;
  if (payload.rootDomainId != null) {
    const root = await c.env.DB.prepare('SELECT id FROM ct_domains WHERE id = ? AND chat_id = ?').bind(payload.rootDomainId, payload.chatId).first();
    if (!root) return;
  }

  const lines = payload.subdomains.map((s) => `• <code>${escapeHtml(s)}</code>`);
  const text =
    `<b>New CT Subdomains Detected</b> (<code>${escapeHtml(payload.rootDomain)}</code>)\n\n` +
    lines.join('\n');

  try {
    await c.api.sendMessage({
      chat_id: payload.chatId,
      text,
      parse_mode: 'HTML',
      reply_markup: inlineKeyboard([[{ text: 'Acknowledge All', data: `ct:ackdom:${payload.rootDomainId ?? 0}` }]]),
    });
  } catch (err) {
    if (err instanceof TelegramError && err.retryAfter) {
      await c.enqueue('ct_alert', payload, { delay: err.retryAfter });
      return;
    }
    log('error', 'ct-ip-reputation-monitor alert failed; retrying queue task', { chatId: payload.chatId, error: String(err) });
    throw err;
  }
}

const summaryEndpoint = defineEndpoint('summary', async (_input: Record<string, unknown>, c: EndpointContext) => {
  if (!list(c.env.ADMIN_CHAT_IDS).includes(String(c.user.id))) {
    throw new UserError('Admins only.');
  }
  const chatId = (c as EndpointContext & { chatId?: number }).chatId ?? c.user.id;
  const { results: domains } = await c.env.DB
    .prepare('SELECT root_domain, created_at FROM ct_domains WHERE owner_user_id = ? ORDER BY created_at DESC LIMIT 20')
    .bind(c.user.id)
    .all();
  const { results: subdomains } = await c.env.DB
    .prepare('SELECT id, root_domain, subdomain, status, first_seen_at FROM ct_subdomains WHERE owner_user_id = ? ORDER BY first_seen_at DESC LIMIT 25')
    .bind(c.user.id)
    .all();
  const { results: lookups } = await c.env.DB
    .prepare('SELECT ip, version, verdict, org, country, created_at FROM ct_ip_lookups WHERE user_id = ? ORDER BY created_at DESC LIMIT 15')
    .bind(c.user.id)
    .all();
  return { domains, subdomains, lookups };
});

export default defineModule({
  name: 'ct-ip-reputation-monitor',
  commands: [
    { command: 'domain', description: { tr: 'İzinli kök alanları yönet (add/del/list)', en: 'Manage allow-listed root domains (add/del/list)' }, admin: true },
    { command: 'scan', description: { tr: 'İzinli alan için CT taraması çalıştır', en: 'Run CT log poll for an allow-listed domain' }, admin: true },
    { command: 'subdomains', description: { tr: 'Keşfedilen alt alan adlarını listele', en: 'List discovered CT subdomains' } },
    { command: 'ip', description: { tr: 'Genel IPv4/IPv6 itibar sorgusu (kotalı)', en: 'Quota-enforced public IPv4/IPv6 reputation lookup' } },
    { command: 'quota', description: { tr: 'Günlük IP sorgu kotasını görüntüle', en: 'Check daily IP lookup quota' } },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('domain', guarded(ownerOnly(), async (c, cmd) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const parts = cmd.args.trim().split(/\s+/).filter(Boolean);
      const action = (parts[0] ?? 'list').toLowerCase();

      if (action === 'list') {
        const { results } = await c.env.DB
          .prepare('SELECT root_domain FROM ct_domains WHERE chat_id = ? ORDER BY created_at DESC')
          .bind(c.chatId)
          .all<{ root_domain: string }>();
        if (!results.length) return c.reply(c.t('domain_empty'));
        return c.reply(`${c.t('domain_list_title')}\n\n${results.map((d) => `• <code>${escapeHtml(d.root_domain)}</code>`).join('\n')}`);
      }

      if (action === 'add' && parts[1]) {
        const domain = normalizeRootDomain(parts[1]);
        await c.env.DB
          .prepare('INSERT OR IGNORE INTO ct_domains (chat_id, owner_user_id, root_domain, created_at) VALUES (?, ?, ?, ?)')
          .bind(c.chatId, c.userId, domain, nowSec())
          .run();
        return c.reply(c.t('domain_added', { domain: escapeHtml(domain) }));
      }

      if (action === 'del' && parts[1]) {
        const domain = normalizeRootDomain(parts[1]);
        await c.env.DB
          .prepare('DELETE FROM ct_domains WHERE chat_id = ? AND root_domain = ?')
          .bind(c.chatId, domain)
          .run();
        return c.reply(c.t('domain_deleted', { domain: escapeHtml(domain) }));
      }

      throw new UserError(c.t('domain_usage'));
    }));

    r.onCommand('scan', guarded(ownerOnly(), async (c, cmd) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const raw = cmd.args.trim();
      const { results } = await c.env.DB
        .prepare('SELECT root_domain FROM ct_domains WHERE chat_id = ?')
        .bind(c.chatId)
        .all<{ root_domain: string }>();
      const allowed = results.map((d) => d.root_domain);
      if (!allowed.length) throw new UserError(c.t('domain_empty'));

      const target = raw ? normalizeRootDomain(raw) : allowed[0]!;
      if (!allowed.includes(target)) {
        throw new UserError(c.t('scan_denied', { domain: escapeHtml(target) }));
      }

      const { total, added } = await syncDomainCt(c, c.chatId, target);
      return c.reply(c.t('scan_done', { domain: escapeHtml(target), total: String(total), added: String(added.length) }));
    }));

    r.onCommand('subdomains', async (c, cmd) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const rawFilter = cmd.args.trim();
      const filterDomain = rawFilter ? normalizeRootDomain(rawFilter) : null;

      const stmt = filterDomain
        ? c.env.DB.prepare('SELECT id, subdomain, status FROM ct_subdomains WHERE chat_id = ? AND root_domain = ? ORDER BY first_seen_at DESC LIMIT 8').bind(c.chatId, filterDomain)
        : c.env.DB.prepare('SELECT id, subdomain, status FROM ct_subdomains WHERE chat_id = ? ORDER BY first_seen_at DESC LIMIT 8').bind(c.chatId);

      const { results } = await stmt.all<{ id: number; subdomain: string; status: string }>();
      if (!results.length) return c.reply(c.t('sub_empty'));

      const lines = results.map((s) => `• <code>${escapeHtml(s.subdomain)}</code> [${escapeHtml(s.status)}]`);
      const kb = results.slice(0, 4).map((s) => [
        { text: `Ack #${s.id}`, data: `ct:ack:${s.id}` },
        { text: `Flag #${s.id}`, data: `ct:flag:${s.id}` },
      ]);
      return c.replyWithKeyboard(`${c.t('sub_title')}\n\n${lines.join('\n')}`, kb);
    });

    r.onCommand('ip', async (c, cmd) => {
      if (c.userId == null) throw new UserError('User required.');
      const rawIp = cmd.args.trim();
      if (!rawIp) throw new UserError(c.t('ip_usage'));

      const { ip } = validatePublicIp(rawIp);
      const quotaDay = utcDayKey();
      const quota = await consumeDailyIpQuota(c.env.DB, c.userId, quotaDay);
      const refundQuota = async () => {
        try {
          await refundDailyIpQuota(c.env.DB, c.userId!, quotaDay);
        } catch (refundError) {
          log('error', 'ct-ip-reputation-monitor quota refund failed', { userId: c.userId, error: String(refundError) });
        }
      };

      let report = await readCachedIp(c.env.CACHE, ip);
      let cached = true;
      if (!report) {
        cached = false;
        try {
          report = await lookupPublicIpReputation(ip);
        } catch (err) {
          await refundQuota();
          throw err;
        }
        if (report.org === 'RDAP unavailable') {
          await refundQuota();
          throw new UserError('RDAP is temporarily unavailable. Your lookup quota was refunded; please try again later.');
        }
        await tryPutCache(c.env.CACHE, `${IP_CACHE_PREFIX}${ip}`, JSON.stringify(report), IP_CACHE_TTL_SEC);
      }

      await c.env.DB
        .prepare('INSERT INTO ct_ip_lookups (user_id, ip, version, verdict, org, country, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .bind(c.userId, report.ip, report.version, report.verdict, report.org, report.country, nowSec())
        .run();

      return c.reply(
        `<b>IP Reputation Report</b>\n` +
        `IP: <code>${escapeHtml(report.ip)}</code> (IPv${report.version})\n` +
        `Verdict: <b>${escapeHtml(report.verdict.toUpperCase())}</b>${cached ? ' (cached)' : ''}\n` +
        `Org/Net: ${escapeHtml(report.org)}\n` +
        `Country: ${escapeHtml(report.country)} | Handle: <code>${escapeHtml(report.handle)}</code>\n` +
        `Range: <code>${escapeHtml(report.cidr)}</code>\n` +
        `Quota left today: ${quota.remaining}/${DAILY_IP_QUOTA}`,
      );
    });

    r.onCommand('quota', async (c) => {
      if (c.userId == null) throw new UserError('User required.');
      const row = await c.env.DB
        .prepare('SELECT count FROM ct_ip_quotas WHERE user_id = ? AND day_key = ?')
        .bind(c.userId, utcDayKey())
        .first<{ count: number }>();
      const used = Number(row?.count ?? 0);
      const remaining = Math.max(0, DAILY_IP_QUOTA - used);
      return c.reply(c.t('quota_status', { used: String(used), limit: String(DAILY_IP_QUOTA), remaining: String(remaining) }));
    });

    r.onCallbackPrefix('ct:ack:', async (c, { rest }) => {
      if (!isGlobalAdmin(c)) return c.answer(c.t('admins_only'), { show_alert: true });
      const id = Number(rest);
      if (!Number.isInteger(id) || id <= 0 || c.chatId == null) return c.answer('Invalid id.', { show_alert: true });
      await c.env.DB.prepare('UPDATE ct_subdomains SET status = ? WHERE id = ? AND chat_id = ?').bind('acked', id, c.chatId).run();
      await c.answer('Marked acknowledged.');
      return c.reply(`Subdomain #${id} marked <b>acked</b>.`);
    });

    r.onCallbackPrefix('ct:flag:', async (c, { rest }) => {
      if (!isGlobalAdmin(c)) return c.answer(c.t('admins_only'), { show_alert: true });
      const id = Number(rest);
      if (!Number.isInteger(id) || id <= 0 || c.chatId == null) return c.answer('Invalid id.', { show_alert: true });
      await c.env.DB.prepare('UPDATE ct_subdomains SET status = ? WHERE id = ? AND chat_id = ?').bind('flagged', id, c.chatId).run();
      await c.answer('Flagged for review.');
      return c.reply(`Subdomain #${id} <b>flagged</b> for review.`);
    });

    r.onCallbackPrefix('ct:ackdom:', async (c, { rest }) => {
      if (!isGlobalAdmin(c)) return c.answer(c.t('admins_only'), { show_alert: true });
      if (c.chatId == null) return c.answer('Chat required.', { show_alert: true });
      const rootId = Number(rest);
      if (!Number.isInteger(rootId) || rootId <= 0) return c.answer('Invalid root domain id.', { show_alert: true });
      const root = await c.env.DB.prepare('SELECT root_domain FROM ct_domains WHERE id = ? AND chat_id = ?').bind(rootId, c.chatId).first<{ root_domain: string }>();
      if (!root) return c.answer('Domain not found.', { show_alert: true });
      await c.env.DB.prepare('UPDATE ct_subdomains SET status = ? WHERE chat_id = ? AND root_domain = ? AND status = ?')
        .bind('acked', c.chatId, root.root_domain, 'new').run();
      await c.answer('All acknowledged.');
      return c.reply(`All new subdomains for <code>${escapeHtml(root.root_domain)}</code> marked <b>acked</b>.`);
    });
  },
  schedules: {
    '0 */12 * * *': pollCtLogs,
  },
  tasks: {
    ct_alert: sendCtAlert,
    ct_poll_domain: async (input: unknown, c: TaskContext) => {
      const payload = input as { chatId?: number; rootDomain?: string };
      if (!payload.chatId || !payload.rootDomain) return;
      await syncDomainCt(c, payload.chatId, payload.rootDomain);
    },
  },
  endpoints: {
    summary: summaryEndpoint,
  },
  privacy: {
    tr: 'ct-ip-reputation-monitor yalnızca izinli kök alanları, keşfedilen alt alan adlarını, günlük IP sorgu sayacını ve son 7 günlük IP sorgu özetini saklar. /forget tüm verilerinizi siler.',
    en: 'ct-ip-reputation-monitor stores only allow-listed root domains, discovered subdomains, daily IP lookup counters, and 7-day IP lookup summaries. /forget deletes all your data.',
  },
  async forget(db, userId) {
    await db.batch([
      db.prepare('DELETE FROM ct_subdomains WHERE owner_user_id = ? OR chat_id = ?').bind(userId, userId),
      db.prepare('DELETE FROM ct_domains WHERE owner_user_id = ? OR chat_id = ?').bind(userId, userId),
      db.prepare('DELETE FROM ct_ip_quotas WHERE user_id = ?').bind(userId),
      db.prepare('DELETE FROM ct_ip_lookups WHERE user_id = ?').bind(userId),
    ]);
  },
  async cleanup(c: BotContext) {
    const cutoff = nowSec() - RETENTION_SEC;
    const oldDay = utcDayKey(cutoff);
    const l = await c.env.DB.prepare('DELETE FROM ct_ip_lookups WHERE created_at < ?').bind(cutoff).run();
    const q = await c.env.DB.prepare('DELETE FROM ct_ip_quotas WHERE day_key < ?').bind(oldDay).run();
    return {
      deletedLookups: Number(l.meta?.changes ?? 0),
      deletedQuotas: Number(q.meta?.changes ?? 0),
    };
  },
});

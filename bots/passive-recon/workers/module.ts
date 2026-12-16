import {
  adminOnly, defineModule, escapeHtml, guarded, nowSec, UserError, type BotContext, type Env,
} from '@workers-lab/engine';
import {
  diffSubdomains, fetchCtSubdomains, fetchDnsPosture, gradeHttpHeaders,
  isDomainInScope, lookupOsv, normalizeScopeDomain,
} from './recon';

async function listScopeDomains(db: D1Database, chatId: number): Promise<string[]> {
  const { results } = await db
    .prepare('SELECT domain FROM recon_targets WHERE chat_id = ? ORDER BY domain')
    .bind(chatId)
    .all<{ domain: string }>();
  return results.map((r) => r.domain);
}

async function runPassiveRecon(
  env: Env,
  chatId: number,
  domain: string,
  fetchImpl: typeof fetch = fetch,
): Promise<string> {
  const allowed = await listScopeDomains(env.DB, chatId);
  if (!allowed.length) {
    throw new UserError('Scope allow-list is empty (fail-closed). Add a domain first with /scope add <domain>.');
  }
  if (!isDomainInScope(domain, allowed)) {
    throw new UserError(`Out of scope: ${domain}. Authorized domains: ${allowed.join(', ')}`);
  }

  const kvKey = `ct:${chatId}:${domain}`;
  const prevRaw = await env.CACHE.get(kvKey);
  const previous = prevRaw ? (JSON.parse(prevRaw) as string[]) : [];
  const current = await fetchCtSubdomains(domain, fetchImpl);
  const newSubs = diffSubdomains(current, previous);
  await env.CACHE.put(kvKey, JSON.stringify(current), { expirationTtl: 30 * 86_400 });

  const [dns, tls] = await Promise.all([
    fetchDnsPosture(domain, fetchImpl),
    gradeHttpHeaders(domain, fetchImpl),
  ]);

  await env.DB.prepare(
    'INSERT INTO recon_runs (chat_id, domain, ct_new_count, dns_summary, tls_grade, created_at) VALUES (?, ?, ?, ?, ?, ?)',
  ).bind(chatId, domain, newSubs.length, dns.summary, tls.grade, nowSec()).run();

  const preview = newSubs.length ? newSubs.slice(0, 5).map(escapeHtml).join(', ') : 'none';
  return (
    `<b>Passive Recon: ${escapeHtml(domain)}</b>\n` +
    `CT subdomains: ${current.length} total, ${newSubs.length} new (${preview})\n` +
    `DNS posture: ${escapeHtml(dns.summary)}\n` +
    `HTTP/TLS headers: Grade <b>${escapeHtml(tls.grade)}</b> (status ${tls.status})`
  );
}

export async function scheduledCtCheck(c: BotContext): Promise<void> {
  const { results } = await c.env.DB
    .prepare('SELECT chat_id, domain FROM recon_targets')
    .all<{ chat_id: number; domain: string }>();
  if (!results.length) return;
  for (const row of results) {
    const subs = await fetchCtSubdomains(row.domain);
    await c.env.CACHE.put(`ct:${row.chat_id}:${row.domain}`, JSON.stringify(subs), { expirationTtl: 30 * 86_400 });
  }
}

export default defineModule({
  name: 'passive-recon',
  commands: [
    { command: 'scope', description: { tr: 'İzinli hedef kapsamını yönet', en: 'Manage authorized scope allow-list' }, admin: true },
    { command: 'recon', description: { tr: 'Kapsam içi pasif keşif çalıştır', en: 'Run in-scope passive recon' }, admin: true },
    { command: 'osv', description: { tr: 'OSV.dev paket zafiyeti sorgula', en: 'Query OSV.dev stack advisories' }, admin: true },
    { command: 'roe', description: { tr: 'Kapsam ve RoE kurallarını göster', en: 'Show Rules of Engagement' } },
  ],
  locales: {
    tr: {
      roe_text: '<b>Rules of Engagement (WPT-03)</b>\n• Boş kapsamda işlem yapılmaz (fail-closed).\n• Sadece /scope ile eklenen alan adları sorgulanır.\n• Aktif tarama, port tarama ve brute-force yasaktır; yalnızca pasif CT, DoH, başlık ve OSV.dev sorguları yapılır.',
    },
    en: {
      roe_text: '<b>Rules of Engagement (WPT-03)</b>\n• Empty scope allow-list = zero target operations (fail-closed).\n• Only domains added via /scope are permitted.\n• Passive-only: CT logs, DoH DNS posture, HTTP header grading, and OSV.dev lookups.',
    },
  },
  register(r) {
    r.onCommand('roe', (c) => c.reply(c.t('roe_text')));

    r.onCommand('scope', guarded(adminOnly(), async (c, cmd) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const [action = '', target = ''] = cmd.args.trim().split(/\s+/);
      if (action === 'list' || !action) {
        const list = await listScopeDomains(c.env.DB, c.chatId);
        return c.reply(list.length ? `<b>Authorized scope:</b>\n${list.map(escapeHtml).join('\n')}` : 'Scope allow-list is empty.');
      }
      if (action === 'add') {
        const domain = normalizeScopeDomain(target);
        await c.env.DB.prepare(
          'INSERT INTO recon_targets (chat_id, domain, added_by, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(chat_id, domain) DO NOTHING',
        ).bind(c.chatId, domain, c.from?.id ?? c.chatId, nowSec()).run();
        return c.reply(`Added to scope: <b>${escapeHtml(domain)}</b>`);
      }
      if (action === 'remove') {
        const domain = normalizeScopeDomain(target);
        await c.env.DB.prepare('DELETE FROM recon_targets WHERE chat_id = ? AND domain = ?').bind(c.chatId, domain).run();
        return c.reply(`Removed from scope: <b>${escapeHtml(domain)}</b>`);
      }
      throw new UserError('Usage: /scope <add|list|remove> [domain]');
    }));

    r.onCommand('recon', guarded(adminOnly(), async (c, cmd) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const domain = normalizeScopeDomain(cmd.args);
      const text = await runPassiveRecon(c.env, c.chatId, domain);
      return c.reply(text, {
        reply_markup: { inline_keyboard: [[{ text: 'Refresh', callback_data: `recon:refresh:${domain}` }]] },
      });
    }));

    r.onCallbackPrefix('recon:', async (c, { rest }) => {
      try {
        const admins = String(c.env.ADMIN_CHAT_IDS ?? '').split(',').map((s) => s.trim()).filter(Boolean); if (!admins.includes(String(c.from?.id ?? c.chatId ?? ''))) return c.answer('Admins only.', { show_alert: true });
        if (c.chatId == null) throw new UserError('Chat required.');
        if (!rest.startsWith('refresh:')) return c.answer('Unknown action');
        const domain = normalizeScopeDomain(rest.slice('refresh:'.length));
        await c.answer('Refreshing passive recon...');
        const text = await runPassiveRecon(c.env, c.chatId, domain);
        return c.reply(text);
      } catch (err) {
        if (err instanceof UserError) return c.answer(err.message, { show_alert: true });
        throw err;
      }
    });

    r.onCommand('osv', guarded(adminOnly(), async (c, cmd) => {
      const [ecosystem = '', pkg = '', version = ''] = cmd.args.trim().split(/\s+/);
      if (!ecosystem || !pkg || !version) {
        throw new UserError('Usage: /osv <ecosystem> <package> <version> (e.g. /osv npm express 4.17.1)');
      }
      const res = await lookupOsv(ecosystem, pkg, version);
      const ids = res.ids.length ? res.ids.map(escapeHtml).join(', ') : 'none';
      return c.reply(`<b>OSV ${escapeHtml(ecosystem)}/${escapeHtml(pkg)}@${escapeHtml(version)}</b>\nAdvisories: ${res.count} (${ids})`);
    }));
  },
  schedules: {
    '0 3 * * *': scheduledCtCheck,
  },
  privacy: {
    tr: 'Yetkili kapsam alan adları ve pasif keşif özetleri saklanır; /forget ile tamamen silinir.',
    en: 'Stores authorized scope domains and passive recon summaries; cleared completely by /forget.',
  },
  async forget(db, userId) {
    await db.prepare('DELETE FROM recon_targets WHERE chat_id = ?').bind(userId).run();
    await db.prepare('DELETE FROM recon_runs WHERE chat_id = ?').bind(userId).run();
  },
});

import {
  adminOnly, defineModule, escapeHtml, guarded, nowSec, UserError, type BotContext, type Env,
} from '@workers-lab/engine';
import {
  diffDnsRecords, fetchDnsRecords, fetchTlsDaysRemaining, gradeSecurityHeaders, validatePublicDomain,
} from './posture';

async function getAllowedDomains(db: D1Database, chatId: number): Promise<string[]> {
  const { results } = await db
    .prepare('SELECT domain FROM posture_domains WHERE chat_id = ? ORDER BY domain')
    .bind(chatId)
    .all<{ domain: string }>();
  return results.map((r) => r.domain);
}

async function runPostureCheck(env: Env, chatId: number, domain: string): Promise<string> {
  const allowed = await getAllowedDomains(env.DB, chatId);
  if (!allowed.length) throw new UserError('Allow-list is empty. Add a domain first with /allow add example.com.');
  if (!allowed.includes(domain)) throw new UserError(`Domain ${domain} is not in the allow-list.`);

  const kvKey = `dns:${chatId}:${domain}`;
  const prevRaw = await env.CACHE.get(kvKey);
  const previous = prevRaw ? (JSON.parse(prevRaw) as Record<string, string[]>) : {};
  const current = await fetchDnsRecords(domain);
  const diff = diffDnsRecords(current, previous);
  await env.CACHE.put(kvKey, JSON.stringify(current), { expirationTtl: 30 * 86_400 });

  const [tlsDays, hdr] = await Promise.all([
    fetchTlsDaysRemaining(domain),
    gradeSecurityHeaders(domain),
  ]);

  await env.DB.prepare(
    'INSERT INTO posture_history (chat_id, domain, tls_days, dns_diff, hdr_grade, created_at) VALUES (?, ?, ?, ?, ?, ?)',
  ).bind(chatId, domain, tlsDays, diff.summary, hdr.grade, nowSec()).run();

  const tlsText = tlsDays >= 0 ? `${tlsDays}d remaining` : 'unknown';
  return (
    `<b>Domain Posture: ${escapeHtml(domain)}</b>\n` +
    `TLS expiry: ${escapeHtml(tlsText)}\n` +
    `DNS diff (A/AAAA/MX/TXT/NS): ${escapeHtml(diff.summary)}\n` +
    `Security headers (HSTS/CSP/XFO): Grade <b>${escapeHtml(hdr.grade)}</b>`
  );
}

export async function scheduledPostureCheck(c: BotContext): Promise<void> {
  const { results } = await c.env.DB
    .prepare('SELECT chat_id, domain FROM posture_domains')
    .all<{ chat_id: number; domain: string }>();
  if (!results.length) return;
  for (const row of results) {
    const recs = await fetchDnsRecords(row.domain);
    await c.env.CACHE.put(`dns:${row.chat_id}:${row.domain}`, JSON.stringify(recs), { expirationTtl: 30 * 86_400 });
  }
}

export default defineModule({
  name: 'wrk-03',
  commands: [
    { command: 'allow', description: { tr: 'İzinli alan adlarını yönet', en: 'Manage posture allow-list' }, admin: true },
    { command: 'posture', description: { tr: 'TLS ve başlık duruşunu kontrol et', en: 'Run TLS, DNS & header posture check' }, admin: true },
    { command: 'dnsdiff', description: { tr: 'DNS kayıt değişimlerini göster', en: 'Check DoH DNS record changes' }, admin: true },
    { command: 'history', description: { tr: 'Son duruş kayıtlarını listele', en: 'Show recent posture history' }, admin: true },
  ],
  register(r) {
    r.onCommand('allow', guarded(adminOnly(), async (c, cmd) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const [action = 'list', target = ''] = cmd.args.trim().split(/\s+/);
      if (action === 'list') {
        const list = await getAllowedDomains(c.env.DB, c.chatId);
        return c.reply(list.length ? `<b>Allow-list:</b>\n${list.map(escapeHtml).join('\n')}` : 'Allow-list is empty.');
      }
      const domain = validatePublicDomain(target);
      if (action === 'add') {
        await c.env.DB.prepare(
          'INSERT INTO posture_domains (chat_id, domain, created_at) VALUES (?, ?, ?) ON CONFLICT(chat_id, domain) DO NOTHING',
        ).bind(c.chatId, domain, nowSec()).run();
        return c.reply(`Added: <b>${escapeHtml(domain)}</b>`);
      }
      if (action === 'remove') {
        await c.env.DB.prepare('DELETE FROM posture_domains WHERE chat_id = ? AND domain = ?').bind(c.chatId, domain).run();
        return c.reply(`Removed: <b>${escapeHtml(domain)}</b>`);
      }
      throw new UserError('Usage: /allow add|list|remove [domain]');
    }));

    r.onCommand('posture', guarded(adminOnly(), async (c, cmd) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const domain = validatePublicDomain(cmd.args);
      const text = await runPostureCheck(c.env, c.chatId, domain);
      return c.reply(text, {
        reply_markup: { inline_keyboard: [[{ text: 'Re-check', callback_data: `posture:recheck:${domain}` }]] },
      });
    }));

    r.onCommand('dnsdiff', guarded(adminOnly(), async (c, cmd) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const domain = validatePublicDomain(cmd.args);
      const allowed = await getAllowedDomains(c.env.DB, c.chatId);
      if (!allowed.includes(domain)) throw new UserError(`Domain ${domain} is not in the allow-list.`);
      const kvKey = `dns:${c.chatId}:${domain}`;
      const prevRaw = await c.env.CACHE.get(kvKey);
      const prev = prevRaw ? (JSON.parse(prevRaw) as Record<string, string[]>) : {};
      const cur = await fetchDnsRecords(domain);
      const diff = diffDnsRecords(cur, prev);
      await c.env.CACHE.put(kvKey, JSON.stringify(cur), { expirationTtl: 30 * 86_400 });
      return c.reply(`<b>DNS Diff (${escapeHtml(domain)}):</b> ${escapeHtml(diff.summary)}`);
    }));

    r.onCommand('history', guarded(adminOnly(), async (c) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const { results } = await c.env.DB
        .prepare('SELECT domain, tls_days, dns_diff, hdr_grade FROM posture_history WHERE chat_id = ? ORDER BY id DESC LIMIT 5')
        .bind(c.chatId)
        .all<{ domain: string; tls_days: number; dns_diff: string; hdr_grade: string }>();
      if (!results.length) return c.reply('No posture history yet.');
      const lines = results.map((x) => `• <b>${escapeHtml(x.domain)}</b>: Grade ${escapeHtml(x.hdr_grade)}, TLS ${x.tls_days}d, DNS ${escapeHtml(x.dns_diff)}`);
      return c.reply(`<b>Recent Posture History:</b>\n${lines.join('\n')}`);
    }));

    r.onCallbackPrefix('posture:', async (c, { rest }) => {
      const admins = String(c.env.ADMIN_CHAT_IDS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
      if (!admins.includes(String(c.from?.id ?? c.chatId ?? ''))) return c.answer('Admins only.', { show_alert: true });
      if (c.chatId == null || !rest.startsWith('recheck:')) return c.answer('Unknown action');
      const domain = validatePublicDomain(rest.slice('recheck:'.length));
      await c.answer('Checking...');
      const text = await runPostureCheck(c.env, c.chatId, domain);
      return c.reply(text);
    });
  },
  schedules: {
    '0 4 * * *': scheduledPostureCheck,
  },
  privacy: {
    tr: 'İzinli alan adları ve duruş geçmişi saklanır; /forget ile silinir.',
    en: 'Stores allow-listed domains and posture history; deleted by /forget.',
  },
  async forget(db, userId) {
    await db.prepare('DELETE FROM posture_domains WHERE chat_id = ?').bind(userId).run();
    await db.prepare('DELETE FROM posture_history WHERE chat_id = ?').bind(userId).run();
  },
});

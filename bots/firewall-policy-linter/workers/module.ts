import {
  adminOnly, defineEndpoint, defineModule, escapeHtml, guarded, log, nowSec, ownerOnly, TelegramError, UserError,
  type BotContext, type EndpointContext, type TaskContext,
} from '@workers-lab/engine';
import { findFirewallProducts, HARDENED_PROFILES, lintFirewallPolicy, type LintReport } from './linter';
import { en, tr } from './locales';

const LATEST_PREFIX = 'fw:latest:';
const CACHE_TTL_SEC = 30 * 86_400;
const RETENTION_SEC = 90 * 86_400;
const ALERT_BATCH = 25;

async function tryPut(cache: KVNamespace, key: string, value: string): Promise<boolean> {
  try {
    await cache.put(key, value, { expirationTtl: CACHE_TTL_SEC });
    return true;
  } catch (err) {
    log('warn', 'fw-linter kv write skipped', { key, error: String(err) });
    return false;
  }
}

function formatReportHtml(report: LintReport, header: string, scoreLine: string, cleanLine: string): string {
  const lines = [header, scoreLine, ''];
  if (!report.findings.length) {
    lines.push(`✅ ${cleanLine}`);
    return lines.join('\n');
  }
  for (const f of report.findings.slice(0, 6)) {
    lines.push(
      `• <b>[${escapeHtml(f.severity)}]</b> L${f.ruleLine} <code>${escapeHtml(f.code)}</code>: ${escapeHtml(f.message)}\n  ↳ Fix: <code>${escapeHtml(f.fix)}</code>`,
    );
  }
  return lines.join('\n');
}

export async function sendBroadcast(input: unknown, c: TaskContext): Promise<void> {
  const payload = (input ?? {}) as { text?: string; cursor?: number };
  const body = String(payload.text ?? '').trim();
  if (!body) return;

  const cursor = payload.cursor ?? Number.MIN_SAFE_INTEGER;
  const { results } = await c.env.DB.prepare(
    'SELECT chat_id FROM firewall_subscribers WHERE chat_id > ? ORDER BY chat_id LIMIT ?',
  )
    .bind(cursor, ALERT_BATCH)
    .all<{ chat_id: number }>();

  let last = cursor;
  const formatted = `🛡 <b>Firewall Advisory</b>\n${escapeHtml(body)}`;
  for (const row of results) {
    try {
      await c.api.sendMessage({ chat_id: row.chat_id, text: formatted, parse_mode: 'HTML' });
    } catch (err) {
      if (err instanceof TelegramError && err.retryAfter) {
        await c.enqueue('notify', { text: body, cursor: last }, { delay: err.retryAfter });
        return;
      }
      log('warn', 'fw-linter advisory failed', { chatId: row.chat_id, error: String(err) });
    }
    last = row.chat_id;
  }
  if (results.length === ALERT_BATCH) {
    await c.enqueue('notify', { text: body, cursor: last }, { delay: 1 });
  }
}

export async function cleanupOldLogs(c: BotContext): Promise<Record<string, number>> {
  const cutoff = nowSec() - RETENTION_SEC;
  const res = await c.env.DB.prepare('DELETE FROM firewall_lint_logs WHERE created_at < ?').bind(cutoff).run();
  return { deletedLogs: res.meta?.changes ?? 0 };
}

const lintPolicyEndpoint = defineEndpoint('lintPolicy', async (input: Record<string, unknown>, c: EndpointContext) => {
  const rules = String(input?.rules ?? '');
  const report = lintFirewallPolicy(rules);
  await c.env.DB.prepare(
    'INSERT INTO firewall_lint_logs (chat_id, user_id, engine, ruleset_snippet, risk_score, severity, findings_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
  )
    .bind(c.user.id, c.user.id, report.engine, rules.trim().slice(0, 500), report.riskScore, report.severity, JSON.stringify(report.findings), nowSec())
    .run();
  await tryPut(c.env.CACHE, `${LATEST_PREFIX}${c.user.id}`, JSON.stringify(report));
  return report;
});

const findProductsEndpoint = defineEndpoint('findProducts', async (input: Record<string, unknown>) => {
  const products = findFirewallProducts({
    segment: typeof input?.segment === 'string' ? input.segment : undefined,
    minGbps: input?.minGbps !== undefined ? Number(input.minGbps) : undefined,
    openSourceOnly: Boolean(input?.openSourceOnly),
  });
  return { products };
});

export default defineModule({
  name: 'firewall-policy-linter',
  commands: [
    { command: 'lint', description: { tr: 'UFW/nftables güvenlik duvarı kurallarını denetle', en: 'Audit UFW/nftables firewall rules' } },
    { command: 'profiles', description: { tr: 'Hazır sıkılaştırılmış kural şablonları', en: 'Hardened firewall baseline templates' } },
    { command: 'finder', description: { tr: 'Kurumsal güvenlik duvarı ürün bulucu', en: 'Enterprise firewall product finder' } },
    { command: 'history', description: { tr: 'Son kural denetim geçmişin', en: 'Your recent policy lint history' } },
    { command: 'subscribe', description: { tr: 'Güvenlik uyarılarına abone ol', en: 'Subscribe chat to security broadcasts' }, admin: true },
    { command: 'unsubscribe', description: { tr: 'Güvenlik uyarılarından çık', en: 'Unsubscribe chat from broadcasts' }, admin: true },
    { command: 'advisory', description: { tr: 'Abone sohbetlere duyuru gönder', en: 'Broadcast advisory to subscribers' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('lint', async (c, cmd) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const report = lintFirewallPolicy(cmd.args);
      const userId = c.userId ?? c.chatId;
      await c.env.DB.prepare(
        'INSERT INTO firewall_lint_logs (chat_id, user_id, engine, ruleset_snippet, risk_score, severity, findings_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      )
        .bind(c.chatId, userId, report.engine, cmd.args.trim().slice(0, 500), report.riskScore, report.severity, JSON.stringify(report.findings), nowSec())
        .run();
      await tryPut(c.env.CACHE, `${LATEST_PREFIX}${userId}`, JSON.stringify(report));

      const header = c.t('lint_header', { engine: escapeHtml(report.engine), count: report.rulesAnalyzed });
      const scoreLine = c.t('lint_score', { score: report.riskScore, severity: escapeHtml(report.severity) });
      return c.reply(formatReportHtml(report, header, scoreLine, c.t('lint_clean')));
    });

    r.onCommand('profiles', (c) => {
      const kb = Object.entries(HARDENED_PROFILES).map(([key, p]) => [{ text: p.title, data: `profile:${key}` }]);
      return c.replyWithKeyboard(c.t('profiles_title'), kb);
    });

    r.onCallbackPrefix('profile:', async (c, { rest }) => {
      const profile = HARDENED_PROFILES[rest];
      if (!profile) return c.answer('Unknown profile', { show_alert: true });
      await c.answer();
      return c.reply(`<b>${escapeHtml(profile.title)}</b> (<code>${escapeHtml(profile.engine)}</code>)\n<pre>${escapeHtml(profile.rules)}</pre>`);
    });

    r.onCommand('finder', (c, cmd) => {
      const argSeg = cmd.args.trim().toLowerCase();
      if (argSeg) {
        const list = findFirewallProducts({ segment: argSeg });
        const rows = list.map((p) => `• <b>${escapeHtml(p.name)}</b> (${escapeHtml(p.vendor)}) — ${p.throughputGbps} Gbps FW / ${p.ngfwGbps} Gbps NGFW\n  ${escapeHtml(p.highlights)}`);
        return c.reply(`${c.t('finder_title')} [<code>${escapeHtml(argSeg)}</code>]\n\n${rows.join('\n')}`);
      }
      const kb = [
        [{ text: 'SMB / Lab', data: 'finder:smb' }, { text: 'Branch / Campus', data: 'finder:branch' }],
        [{ text: 'Data Center', data: 'finder:datacenter' }, { text: 'Cloud / Edge', data: 'finder:cloud' }],
      ];
      return c.replyWithKeyboard(c.t('finder_title'), kb);
    });

    r.onCallbackPrefix('finder:', async (c, { rest }) => {
      const list = findFirewallProducts({ segment: rest });
      await c.answer();
      const rows = list.map((p) => `• <b>${escapeHtml(p.name)}</b> (${escapeHtml(p.vendor)}) — ${p.throughputGbps} Gbps FW / ${p.ngfwGbps} Gbps NGFW\n  ${escapeHtml(p.highlights)}`);
      return c.reply(`${c.t('finder_title')} [<code>${escapeHtml(rest)}</code>]\n\n${rows.join('\n')}`);
    });

    r.onCommand('history', async (c) => {
      const userId = c.userId ?? c.chatId;
      if (userId == null) return c.reply(c.t('history_empty'));
      const { results } = await c.env.DB.prepare(
        'SELECT engine, risk_score, severity, ruleset_snippet FROM firewall_lint_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT 5',
      )
        .bind(userId)
        .all<{ engine: string; risk_score: number; severity: string; ruleset_snippet: string }>();
      if (!results.length) return c.reply(c.t('history_empty'));
      const lines = results.map(
        (row, i) => `${i + 1}. [<b>${escapeHtml(row.severity)}</b> ${row.risk_score}/100] (<code>${escapeHtml(row.engine)}</code>) <code>${escapeHtml(row.ruleset_snippet.slice(0, 60))}</code>`,
      );
      return c.reply(`${c.t('history_title')}\n\n${lines.join('\n')}`);
    });

    r.onCommand('subscribe', guarded(adminOnly(), async (c) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const userId = c.userId ?? c.chatId;
      await c.env.DB.prepare(
        'INSERT INTO firewall_subscribers (chat_id, added_by, created_at) VALUES (?, ?, ?) ON CONFLICT(chat_id) DO UPDATE SET added_by = excluded.added_by',
      )
        .bind(c.chatId, userId, nowSec())
        .run();
      return c.reply(c.t('sub_ok'));
    }));

    r.onCommand('unsubscribe', guarded(adminOnly(), async (c) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      await c.env.DB.prepare('DELETE FROM firewall_subscribers WHERE chat_id = ?').bind(c.chatId).run();
      return c.reply(c.t('unsub_ok'));
    }));

    r.onCommand('advisory', guarded(ownerOnly(), async (c, cmd) => {
      const text = cmd.args.trim();
      if (!text) throw new UserError(c.t('bcast_empty'));
      await c.core.enqueue('notify', { text });
      return c.reply(c.t('bcast_queued'));
    }));
  },
  tasks: {
    notify: sendBroadcast,
  },
  schedules: {
    '0 3 * * *': async (c) => {
      await cleanupOldLogs(c);
    },
  },
  endpoints: {
    lintPolicy: lintPolicyEndpoint,
    findProducts: findProductsEndpoint,
  },
  privacy: {
    tr: 'Firewall Policy Linter modülü son kural denetim özetlerini ve abonelik kaydını D1 üzerinde 90 gün saklar; /forget komutuyla tamamı silinir.',
    en: 'Firewall Policy Linter stores recent policy audit summaries and chat subscriptions in D1 for 90 days; /forget deletes all of them.',
  },
  async forget(db, userId) {
    await db.prepare('DELETE FROM firewall_lint_logs WHERE user_id = ? OR chat_id = ?').bind(userId, userId).run();
    await db.prepare('DELETE FROM firewall_subscribers WHERE chat_id = ? OR added_by = ?').bind(userId, userId).run();
  },
  async cleanup(c) {
    return cleanupOldLogs(c);
  },
});

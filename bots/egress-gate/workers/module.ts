import {
  adminOnly, defineEndpoint, defineModule, envOf, escapeHtml, guarded, HttpError, isChatAdmin,
  json, log, nowSec, readJson, safeEqual, TelegramError, UserError,
  type BotContext, type EndpointContext, type Env, type TaskContext,
} from '@workers-lab/engine';
import { en, tr } from './locales';
import {
  evaluateEgress, normalizeRuleDomain, type EgressEvaluation, type EgressRule,
} from './policy';

export interface EgressEnv {
  EGRESS_API_TOKEN?: string;
}

export const COST_WINDOW_SEC = 900; // 15-minute weighted window
export const COST_BUDGET = 25;      // weighted cost budget before auto-quarantine
export const TEMP_ALLOW_TTL_SEC = 3600;
export const QUARANTINE_TTL_SEC = 3600;
const ALERT_BATCH = 25;

interface DecisionRow {
  id: string;
  user_id: number;
  client_id: string;
  target: string;
  host: string;
  verdict: string;
  reason: string;
  entropy: number;
  exfil_score: number;
  cost: number;
  dns_ips: string | null;
  created_at: number;
}

interface QuarantineRow {
  client_id: string;
  reason: string;
  score: number;
  quarantined_at: number;
  expires_at: number;
}

export interface AlertPayload {
  decisionId: string;
  clientId: string;
  host: string;
  verdict: string;
  reason: string;
  entropy: number;
  exfilScore: number;
  cost: number;
  windowCost: number;
  quarantined: boolean;
  cursor?: number;
}

/** Sanitize client_id to safe identifier characters. */
export function sanitizeClientId(raw: string | undefined, fallback: string): string {
  const cleaned = (raw ?? '').trim().replace(/[^a-zA-Z0-9._:-]/g, '').slice(0, 48);
  return cleaned || fallback;
}

/** Generate a short URL-safe decision ID. */
function makeDecisionId(): string {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Atomic weighted cost counter in D1 (`counters` table — zero per-request KV writes). */
export async function addWeightedCost(db: D1Database, clientId: string, weight: number, now: number): Promise<number> {
  const win = Math.floor(now / COST_WINDOW_SEC);
  const key = `egress:cost:${clientId}`;
  const row = await db
    .prepare(
      'INSERT INTO counters (key, win, hits) VALUES (?, ?, ?) ' +
      'ON CONFLICT (key, win) DO UPDATE SET hits = hits + excluded.hits RETURNING hits',
    )
    .bind(key, win, weight)
    .first<{ hits: number }>();
  return row?.hits ?? weight;
}

/** Safely cache a small policy snapshot in KV only on admin changes (catches 1,000/day quota errors). */
async function tryCacheSnapshot(cache: KVNamespace, key: string, value: unknown): Promise<void> {
  try {
    await cache.put(key, JSON.stringify(value), { expirationTtl: 86_400 });
  } catch (err) {
    log('warn', 'egress-gate cache write skipped', { key, error: String(err) });
  }
}

async function loadRules(db: D1Database): Promise<EgressRule[]> {
  const { results } = await db
    .prepare('SELECT domain, action, expires_at FROM egress_rules ORDER BY domain')
    .all<EgressRule>();
  return results;
}

async function isClientQuarantined(db: D1Database, clientId: string, now: number): Promise<boolean> {
  const row = await db
    .prepare('SELECT expires_at FROM egress_quarantine WHERE client_id = ? AND expires_at > ?')
    .bind(clientId, now)
    .first<{ expires_at: number }>();
  return row !== null;
}

async function quarantineClient(
  db: D1Database,
  clientId: string,
  reason: string,
  score: number,
  now: number,
  ttlSec = QUARANTINE_TTL_SEC,
): Promise<void> {
  await db
    .prepare(
      'INSERT INTO egress_quarantine (client_id, reason, score, quarantined_at, expires_at) VALUES (?, ?, ?, ?, ?) ' +
      'ON CONFLICT(client_id) DO UPDATE SET reason = excluded.reason, score = excluded.score, ' +
      'quarantined_at = excluded.quarantined_at, expires_at = excluded.expires_at',
    )
    .bind(clientId, reason, score, now, now + ttlSec)
    .run();
}

export function actionKeyboard(decisionId: string) {
  return [
    [
      { text: '⏱ Temp Allow 1h', data: `eg:ta:${decisionId}` },
      { text: '🚫 Permanent Block', data: `eg:pb:${decisionId}` },
    ],
    [{ text: '🔒 Quarantine Client', data: `eg:qc:${decisionId}` }],
  ];
}

export function formatDecisionHtml(
  decisionId: string,
  clientId: string,
  ev: EgressEvaluation,
  windowCost: number,
  quarantined: boolean,
): string {
  const icon = ev.verdict === 'allow' ? '✅' : '🛑';
  const ips = ev.dnsIps.length ? ev.dnsIps.join(', ') : ev.dnsStatus;
  return (
    `${icon} <b>Egress ${ev.verdict.toUpperCase()}</b> (<code>${escapeHtml(decisionId)}</code>)\n` +
    `• <b>Client:</b> <code>${escapeHtml(clientId)}</code>${quarantined ? ' 🔒 <b>QUARANTINED</b>' : ''}\n` +
    `• <b>Host:</b> <code>${escapeHtml(ev.host)}</code>\n` +
    `• <b>Reason:</b> <code>${escapeHtml(ev.reason)}</code>` +
    (ev.matchedRule ? ` (rule: <code>${escapeHtml(ev.matchedRule)}</code>)` : '') + '\n' +
    `• <b>Entropy / Exfil:</b> <code>${ev.entropy.toFixed(2)}</code> bits · score <code>${ev.exfilScore}/100</code>\n` +
    `• <b>DNS A:</b> <code>${escapeHtml(ips)}</code>\n` +
    `• <b>Weighted Cost:</b> +${ev.cost} (15m total: <code>${windowCost}/${COST_BUDGET}</code>)`
  );
}

/** Core egress check workflow shared by `/check` command and `POST /m/egress-gate/egress/check`. */
export async function runEgressCheck(params: {
  db: D1Database;
  enqueue: (task: string, input: unknown) => Promise<void>;
  rawTarget: string;
  clientId: string;
  userId: number;
  fetcher?: typeof fetch;
}): Promise<{
  id: string;
  evaluation: EgressEvaluation;
  windowCost: number;
  quarantined: boolean;
}> {
  const now = nowSec();
  const alreadyQuarantined = await isClientQuarantined(params.db, params.clientId, now);
  const rules = await loadRules(params.db);
  const evaluation = await evaluateEgress(params.rawTarget, rules, now, {
    quarantined: alreadyQuarantined,
    fetcher: params.fetcher,
  });

  const windowCost = await addWeightedCost(params.db, params.clientId, evaluation.cost, now);
  let quarantined = alreadyQuarantined;

  if (!alreadyQuarantined && (windowCost > COST_BUDGET || evaluation.reason === 'dns_rebinding' || evaluation.reason === 'dns_tunnel_suspected')) {
    const qReason = windowCost > COST_BUDGET ? `weighted_quota_exceeded:${windowCost}` : evaluation.reason;
    await quarantineClient(params.db, params.clientId, qReason, Math.max(evaluation.exfilScore, windowCost), now);
    quarantined = true;
  }

  const id = makeDecisionId();
  await params.db
    .prepare(
      'INSERT INTO egress_decisions (id, user_id, client_id, target, host, verdict, reason, entropy, exfil_score, cost, dns_ips, created_at) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
    )
    .bind(
      id,
      params.userId,
      params.clientId,
      evaluation.target,
      evaluation.host,
      evaluation.verdict,
      evaluation.reason,
      evaluation.entropy,
      evaluation.exfilScore,
      evaluation.cost,
      evaluation.dnsIps.join(','),
      now,
    )
    .run();

  if (evaluation.verdict === 'block' || quarantined) {
    const payload: AlertPayload = {
      decisionId: id,
      clientId: params.clientId,
      host: evaluation.host,
      verdict: evaluation.verdict,
      reason: evaluation.reason,
      entropy: evaluation.entropy,
      exfilScore: evaluation.exfilScore,
      cost: evaluation.cost,
      windowCost,
      quarantined,
    };
    await params.enqueue('egress_alert', payload);
  }

  return { id, evaluation, windowCost, quarantined };
}

/** Queue task: fan-out egress alerts with inline remediation buttons. */
export async function sendEgressAlert(input: unknown, c: TaskContext): Promise<void> {
  const payload = (input ?? {}) as AlertPayload;
  if (!payload.decisionId) return;

  const cursor = payload.cursor ?? Number.MIN_SAFE_INTEGER;
  const { results } = await c.env.DB.prepare(
    'SELECT chat_id FROM egress_alerts WHERE chat_id > ? ORDER BY chat_id LIMIT ?',
  )
    .bind(cursor, ALERT_BATCH)
    .all<{ chat_id: number }>();

  const text =
    `🚨 <b>Egress Gate Alert</b> (<code>${escapeHtml(payload.decisionId)}</code>)\n` +
    `• <b>Client:</b> <code>${escapeHtml(payload.clientId)}</code>${payload.quarantined ? ' 🔒 <b>AUTO-QUARANTINED</b>' : ''}\n` +
    `• <b>Host:</b> <code>${escapeHtml(payload.host)}</code>\n` +
    `• <b>Reason:</b> <code>${escapeHtml(payload.reason)}</code>\n` +
    `• <b>Entropy / Exfil:</b> <code>${Number(payload.entropy ?? 0).toFixed(2)}</code> bits · <code>${payload.exfilScore}/100</code>\n` +
    `• <b>15m Cost:</b> <code>${payload.windowCost}/${COST_BUDGET}</code>`;

  const reply_markup = {
    inline_keyboard: actionKeyboard(payload.decisionId).map((row) =>
      row.map((b) => ({ text: b.text, callback_data: b.data })),
    ),
  };

  let last = cursor;
  for (const row of results) {
    try {
      await c.api.sendMessage({ chat_id: row.chat_id, text, parse_mode: 'HTML', reply_markup });
    } catch (err) {
      if (err instanceof TelegramError && err.retryAfter) {
        await c.enqueue('egress_alert', { ...payload, cursor: last }, { delay: err.retryAfter });
        return;
      }
      log('warn', 'egress-gate alert failed', { chatId: row.chat_id, error: String(err) });
    }
    last = row.chat_id;
  }
  if (results.length === ALERT_BATCH) {
    await c.enqueue('egress_alert', { ...payload, cursor: last }, { delay: 1 });
  }
}

/** Daily cron (08:00 UTC): send 24h egress security digest to subscribed chats. */
export async function sendDailyDigest(c: BotContext): Promise<void> {
  const since = nowSec() - 86_400;
  const stats = await c.env.DB.prepare(
    'SELECT COUNT(*) AS total, ' +
    "SUM(CASE WHEN verdict = 'block' THEN 1 ELSE 0 END) AS blocked, " +
    'MAX(exfil_score) AS max_exfil ' +
    'FROM egress_decisions WHERE created_at >= ?',
  )
    .bind(since)
    .first<{ total: number; blocked: number | null; max_exfil: number | null }>();

  const { results: topBlocked } = await c.env.DB.prepare(
    "SELECT host, COUNT(*) AS hits FROM egress_decisions WHERE verdict = 'block' AND created_at >= ? " +
    'GROUP BY host ORDER BY hits DESC LIMIT 5',
  )
    .bind(since)
    .all<{ host: string; hits: number }>();

  const qRow = await c.env.DB.prepare(
    'SELECT COUNT(*) AS cnt FROM egress_quarantine WHERE expires_at > ?',
  )
    .bind(nowSec())
    .first<{ cnt: number }>();

  const total = stats?.total ?? 0;
  const blocked = stats?.blocked ?? 0;
  const maxExfil = stats?.max_exfil ?? 0;
  const topLines = topBlocked.length
    ? topBlocked.map((r) => `  • <code>${escapeHtml(r.host)}</code> (${r.hits})`).join('\n')
    : '  • None';

  const text =
    `📊 <b>Egress Gate — 24h Digest</b>\n` +
    `• Checks: <b>${total}</b> (Blocked: <b>${blocked}</b>, Allowed: <b>${total - blocked}</b>)\n` +
    `• Peak Exfil Score: <b>${maxExfil}/100</b>\n` +
    `• Active Quarantines: <b>${qRow?.cnt ?? 0}</b>\n` +
    `• Top Blocked Hosts:\n${topLines}`;

  await tryCacheSnapshot(c.env.CACHE, 'egress:digest:latest', { total, blocked, maxExfil, generatedAt: nowSec() });

  const { results: chats } = await c.env.DB.prepare('SELECT chat_id FROM egress_alerts LIMIT 25').all<{ chat_id: number }>();
  for (const row of chats) {
    try {
      await c.api.sendMessage({ chat_id: row.chat_id, text, parse_mode: 'HTML' });
    } catch (err) {
      log('warn', 'egress-gate digest send failed', { chatId: row.chat_id, error: String(err) });
    }
  }
}

/** Authenticate `POST /m/egress-gate/egress/check` fail-closed with Bearer token. */
function verifyApiBearer(req: Request, env: Env): void {
  const token = (envOf<EgressEnv>({ env }).EGRESS_API_TOKEN || env.ADMIN_TOKEN || '').trim();
  if (!token) throw new HttpError(503, 'Egress API token is not configured (fail-closed).');
  const auth = req.headers.get('authorization') ?? '';
  const m = /^Bearer\s+(.+)$/i.exec(auth.trim());
  if (!m || !safeEqual(m[1]!, token)) throw new HttpError(401, 'Unauthorized');
}

/** Mini App endpoint: returns recent egress decisions, quarantined clients, and rules. */
const dashboardEndpoint = defineEndpoint('dashboard', async (_input: Record<string, unknown>, c: EndpointContext) => {
  const now = nowSec();
  const [decisions, quarantines, rules] = await Promise.all([
    c.env.DB.prepare(
      'SELECT id, client_id, host, verdict, reason, entropy, exfil_score, cost, created_at ' +
      'FROM egress_decisions ORDER BY created_at DESC LIMIT 20',
    ).all<DecisionRow>(),
    c.env.DB.prepare(
      'SELECT client_id, reason, score, quarantined_at, expires_at FROM egress_quarantine WHERE expires_at > ? ORDER BY quarantined_at DESC LIMIT 20',
    ).bind(now).all<QuarantineRow>(),
    c.env.DB.prepare(
      'SELECT domain, action, expires_at FROM egress_rules WHERE expires_at IS NULL OR expires_at > ? ORDER BY domain LIMIT 50',
    ).bind(now).all<EgressRule>(),
  ]);
  return {
    decisions: decisions.results,
    quarantines: quarantines.results,
    rules: rules.results,
  };
});

export default defineModule({
  name: 'egress-gate',
  commands: [
    { command: 'check', description: { tr: 'Egress hedefini (SSRF/DoH/entropi) denetle', en: 'Evaluate an egress target (SSRF/DoH/entropy)' } },
    { command: 'allow', description: { tr: 'Egress izin listesini yönet (add/list/remove)', en: 'Manage egress allow-list (add/list/remove)' } },
    { command: 'quarantine', description: { tr: 'Karantinadaki istemcileri listele/çıkar', en: 'List or release quarantined clients' } },
    { command: 'alerts', description: { tr: 'Bu sohbet için egress alarmlarını aç/kapat', en: 'Toggle egress alerts for this chat' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('allow', async (c, cmd) => {
      const parts = cmd.args.trim().split(/\s+/).filter(Boolean);
      const sub = (parts[0] ?? 'list').toLowerCase();

      if (sub === 'list') {
        const now = nowSec();
        const rules = (await loadRules(c.env.DB)).filter((x) => x.expires_at === null || x.expires_at > now);
        if (!rules.length) return c.reply(c.t('allow_empty'));
        const lines = rules.map((x) => {
          const badge = x.action === 'allow' ? '✅' : '🚫';
          const ttl = x.expires_at ? ` (TTL ${Math.max(1, Math.ceil((x.expires_at - now) / 60))}m)` : '';
          return `${badge} <code>${escapeHtml(x.domain)}</code>${ttl}`;
        });
        return c.reply(`${c.t('allow_title')}\n\n${lines.join('\n')}`);
      }

      // Mutating subcommands require admin
      if (!(await isChatAdmin(c))) throw new UserError('This command is for admins only.');

      if (sub === 'add') {
        const domain = normalizeRuleDomain(parts[1] ?? '');
        if (!domain) throw new UserError(c.t('allow_bad_domain'));
        await c.env.DB.prepare(
          "INSERT INTO egress_rules (domain, action, expires_at, created_by, created_at) VALUES (?, 'allow', NULL, ?, ?) " +
          "ON CONFLICT(domain) DO UPDATE SET action = 'allow', expires_at = NULL, created_by = excluded.created_by",
        )
          .bind(domain, c.userId ?? 0, nowSec())
          .run();
        await tryCacheSnapshot(c.env.CACHE, 'egress:rules:updated', { domain, action: 'allow', at: nowSec() });
        return c.reply(c.t('allow_added', { domain: escapeHtml(domain) }));
      }

      if (sub === 'remove' || sub === 'rm') {
        const domain = normalizeRuleDomain(parts[1] ?? '');
        if (!domain) throw new UserError(c.t('allow_bad_domain'));
        await c.env.DB.prepare('DELETE FROM egress_rules WHERE domain = ?').bind(domain).run();
        await tryCacheSnapshot(c.env.CACHE, 'egress:rules:updated', { domain, action: 'remove', at: nowSec() });
        return c.reply(c.t('allow_removed', { domain: escapeHtml(domain) }));
      }

      return c.reply(c.t('allow_usage'));
    });

    r.onCommand('check', async (c, cmd) => {
      const parts = cmd.args.trim().split(/\s+/).filter(Boolean);
      const target = parts[0];
      if (!target) return c.reply(c.t('check_usage'));
      const clientId = sanitizeClientId(parts[1], `tg:${c.userId ?? 0}`);

      const res = await runEgressCheck({
        db: c.env.DB,
        enqueue: (task, input) => c.core.enqueue(task, input),
        rawTarget: target,
        clientId,
        userId: c.userId ?? 0,
      });

      const html = formatDecisionHtml(res.id, clientId, res.evaluation, res.windowCost, res.quarantined);
      if ((await isChatAdmin(c)) && res.evaluation.verdict === 'block') {
        return c.replyWithKeyboard(html, actionKeyboard(res.id));
      }
      return c.reply(html);
    });

    r.onCommand('quarantine', async (c, cmd) => {
      const parts = cmd.args.trim().split(/\s+/).filter(Boolean);
      const sub = (parts[0] ?? 'list').toLowerCase();
      const now = nowSec();

      if (sub === 'list') {
        const { results } = await c.env.DB.prepare(
          'SELECT client_id, reason, score, expires_at FROM egress_quarantine WHERE expires_at > ? ORDER BY quarantined_at DESC LIMIT 20',
        )
          .bind(now)
          .all<QuarantineRow>();
        if (!results.length) return c.reply(c.t('quarantine_empty'));
        const lines = results.map((q) => {
          const mins = Math.max(1, Math.ceil((q.expires_at - now) / 60));
          return `🔒 <code>${escapeHtml(q.client_id)}</code> — ${escapeHtml(q.reason)} (score ${q.score}, ${mins}m left)`;
        });
        return c.reply(`${c.t('quarantine_title')}\n\n${lines.join('\n')}`);
      }

      if (sub === 'release') {
        if (!(await isChatAdmin(c))) throw new UserError('This command is for admins only.');
        const clientId = sanitizeClientId(parts[1], '');
        if (!clientId) return c.reply(c.t('quarantine_usage'));
        await c.env.DB.prepare('DELETE FROM egress_quarantine WHERE client_id = ?').bind(clientId).run();
        return c.reply(c.t('quarantine_released', { client: escapeHtml(clientId) }));
      }

      return c.reply(c.t('quarantine_usage'));
    });

    r.onCommand('alerts', guarded(adminOnly(), async (c, cmd) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const mode = cmd.args.trim().toLowerCase();
      if (mode === 'on') {
        await c.env.DB.prepare(
          'INSERT INTO egress_alerts (chat_id, created_at) VALUES (?, ?) ON CONFLICT(chat_id) DO NOTHING',
        )
          .bind(c.chatId, nowSec())
          .run();
        return c.reply(c.t('alerts_on'));
      }
      if (mode === 'off') {
        await c.env.DB.prepare('DELETE FROM egress_alerts WHERE chat_id = ?').bind(c.chatId).run();
        return c.reply(c.t('alerts_off'));
      }
      return c.reply(c.t('alerts_usage'));
    }));

    r.onCallbackPrefix('eg:', async (c, { rest }) => {
      if (!(await isChatAdmin(c))) return c.answer(c.t('admins_only'), { show_alert: true });
      const [action, decisionId] = rest.split(':');
      if (!action || !decisionId) return c.answer(c.t('cb_not_found'), { show_alert: true });

      const dec = await c.env.DB.prepare(
        'SELECT id, client_id, host, exfil_score FROM egress_decisions WHERE id = ?',
      )
        .bind(decisionId)
        .first<{ id: string; client_id: string; host: string; exfil_score: number }>();
      if (!dec) return c.answer(c.t('cb_not_found'), { show_alert: true });

      const now = nowSec();
      if (action === 'ta') {
        const domain = normalizeRuleDomain(dec.host);
        if (!domain) return c.answer(c.t('cb_invalid_host'), { show_alert: true });
        await c.env.DB.prepare(
          "INSERT INTO egress_rules (domain, action, expires_at, created_by, created_at) VALUES (?, 'allow', ?, ?, ?) " +
          "ON CONFLICT(domain) DO UPDATE SET action = 'allow', expires_at = excluded.expires_at, created_by = excluded.created_by",
        )
          .bind(domain, now + TEMP_ALLOW_TTL_SEC, c.userId ?? 0, now)
          .run();
        await c.answer(c.t('cb_temp_allowed', { host: domain }));
        return c.reply(`⏱ Temp-allowed <code>${escapeHtml(domain)}</code> for 60m.`);
      }

      if (action === 'pb') {
        const domain = normalizeRuleDomain(dec.host);
        if (!domain) return c.answer(c.t('cb_invalid_host'), { show_alert: true });
        await c.env.DB.prepare(
          "INSERT INTO egress_rules (domain, action, expires_at, created_by, created_at) VALUES (?, 'block', NULL, ?, ?) " +
          "ON CONFLICT(domain) DO UPDATE SET action = 'block', expires_at = NULL, created_by = excluded.created_by",
        )
          .bind(domain, c.userId ?? 0, now)
          .run();
        await c.answer(c.t('cb_perm_blocked', { host: domain }));
        return c.reply(`🚫 Permanently blocked <code>${escapeHtml(domain)}</code>.`);
      }

      if (action === 'qc') {
        await quarantineClient(c.env.DB, dec.client_id, `admin_quarantine:${dec.id}`, dec.exfil_score, now);
        await c.answer(c.t('cb_quarantined', { client: dec.client_id }));
        return c.reply(`🔒 Quarantined client <code>${escapeHtml(dec.client_id)}</code> for 60m.`);
      }

      return c.answer(c.t('cb_not_found'), { show_alert: true });
    });
  },
  routes: [
    {
      method: 'POST',
      path: '/egress/check',
      handler: async (req, env) => {
        verifyApiBearer(req, env);
        const body = await readJson<{ target?: string; client_id?: string }>(req);
        const target = typeof body.target === 'string' ? body.target.trim() : '';
        if (!target) throw new HttpError(400, 'Field "target" is required.');
        const clientId = sanitizeClientId(body.client_id, 'api:default');

        const res = await runEgressCheck({
          db: env.DB,
          enqueue: async (name, input) => {
            await env.TASKS.send({ name, input, enqueuedAt: nowSec() });
          },
          rawTarget: target,
          clientId,
          userId: 0,
        });

        const status = res.evaluation.verdict === 'allow' ? 200 : 403;
        return json(
          {
            id: res.id,
            client_id: clientId,
            verdict: res.evaluation.verdict,
            reason: res.evaluation.reason,
            host: res.evaluation.host,
            entropy: res.evaluation.entropy,
            exfil_score: res.evaluation.exfilScore,
            cost: res.evaluation.cost,
            window_cost: res.windowCost,
            cost_budget: COST_BUDGET,
            quarantined: res.quarantined,
            dns_ips: res.evaluation.dnsIps,
          },
          { status },
        );
      },
    },
  ],
  tasks: {
    egress_alert: sendEgressAlert,
  },
  schedules: {
    '0 8 * * *': sendDailyDigest,
  },
  endpoints: {
    dashboard: dashboardEndpoint,
  },
  privacy: {
    tr: 'egress-gate; izin/engel kurallarını, karantina kayıtlarını, son 14 günlük egress karar kayıtlarını ve alarm sohbet kimliklerini D1 üzerinde saklar.',
    en: 'egress-gate stores allow/block rules, active client quarantines, 14-day egress decision logs, and alert chat IDs in D1.',
  },
  async forget(db, userId) {
    await db.prepare('DELETE FROM egress_decisions WHERE user_id = ?').bind(userId).run();
    await db.prepare('DELETE FROM egress_alerts WHERE chat_id = ?').bind(userId).run();
    await db.prepare('DELETE FROM egress_quarantine WHERE client_id = ?').bind(`tg:${userId}`).run();
  },
  async cleanup(c) {
    const now = nowSec();
    const cutoff = now - 14 * 86_400;
    const [r, q, d] = await c.env.DB.batch([
      c.env.DB.prepare('DELETE FROM egress_rules WHERE expires_at IS NOT NULL AND expires_at <= ?').bind(now),
      c.env.DB.prepare('DELETE FROM egress_quarantine WHERE expires_at <= ?').bind(now),
      c.env.DB.prepare('DELETE FROM egress_decisions WHERE created_at < ?').bind(cutoff),
    ]);
    return {
      expiredRules: r?.meta.changes ?? 0,
      expiredQuarantines: q?.meta.changes ?? 0,
      oldDecisions: d?.meta.changes ?? 0,
    };
  },
});

import {
  defineEndpoint,
  defineModule,
  envOf,
  escapeHtml,
  guarded,
  HttpError,
  inlineKeyboard,
  isGlobalAdmin,
  json,
  list,
  log,
  nowSec,
  ownerOnly,
  problem,
  rateLimit,
  readJson,
  requireInt,
  TelegramError,
  UserError,
  verifyAccess,
  type BotContext,
  type EndpointContext,
  type Env,
  type Handler,
  type TaskContext,
} from '@workers-lab/engine';
import {
  buildDohJsonSinkholeResponse,
  decodeBase64Url,
  DNS_TYPE,
  DnsFormatError,
  MAX_DNS_PACKET_BYTES,
  parseDnsQuery,
  parseQtype,
  qtypeToName,
  synthesizeSinkholeResponse,
} from './dns';
import { CURATED_FEEDS, fetchThreatFeed } from './feeds';
import { en, tr } from './locales';
import {
  evaluatePolicy,
  normalizeDomain,
  requireValidDomain,
  validateFirewallMode,
  validateSinkholeMode,
  type PolicyVerdict,
} from './policy';
import {
  cleanupOldLogs,
  countRules,
  createAlert,
  deleteRule,
  forgetUser,
  getAlertById,
  getSettings,
  getStats,
  hashClientProfile,
  invalidatePolicyCache,
  listOpenAlerts,
  listRecentAudits,
  listRules,
  loadPolicySnapshot,
  readFeedSyncMeta,
  recordAudit,
  recordQueryLog,
  saveFeedSyncMeta,
  setSetting,
  updateAlertStatus,
  upsertFeedRules,
  upsertRule,
} from './storage';
import { forwardDohJson, forwardDohWire, UpstreamFetchError, UpstreamSecurityError } from './upstream';

export const DOH_RATE_LIMIT = { limit: 60, windowSec: 60 } as const;
export const ALERT_THROTTLE_SEC = 300;
const ALERT_BATCH_LIMIT = 25;
const HIGH_PRIORITY_CATEGORIES = new Set([
  'malware',
  'malware-ads',
  'phishing',
  'c2',
  'lockdown',
  'custom',
  'strict-tracker',
]);

export interface DohAlertPayload {
  alertId: number;
  domain: string;
  qtype: string;
  category: string;
  decision: string;
}

export interface DohDeps {
  fetcher?: typeof fetch;
  enqueueAlert?: (env: Env, payload: DohAlertPayload) => Promise<void>;
}

async function defaultEnqueueAlert(env: Env, payload: DohAlertPayload): Promise<void> {
  if (!env.TASKS) return;
  await env.TASKS.send({
    name: 'doh_alert',
    input: payload,
    enqueuedAt: nowSec(),
  });
}

async function enforceDohRateLimit(req: Request, env: Env): Promise<string> {
  const rawIp = req.headers.get('cf-connecting-ip') ?? 'anonymous';
  const profileHash = await hashClientProfile(rawIp, env.BOT_USERNAME || 'doh-guard');
  const ok = await rateLimit(env.DB, `doh:rl:${profileHash}`, DOH_RATE_LIMIT.limit, DOH_RATE_LIMIT.windowSec);
  if (!ok) {
    throw new HttpError(429, 'Rate limit exceeded', { 'retry-after': String(DOH_RATE_LIMIT.windowSec) });
  }
  return profileHash;
}

export async function evaluateAndLogDoH(params: {
  domain: string;
  qtype: number;
  profileHash: string;
  env: Env;
  deps?: DohDeps;
}): Promise<{ verdict: PolicyVerdict; sinkholeMode: 'zero_ip' | 'nxdomain' }> {
  const snapshot = await loadPolicySnapshot(params.env);
  const verdict = evaluatePolicy(params.domain, snapshot);
  const qtypeName = qtypeToName(params.qtype);

  try {
    await recordQueryLog(params.env.DB, {
      domain: verdict.domain || 'invalid',
      qtype: qtypeName,
      decision: verdict.decision,
      matchedRule: verdict.matchedRule,
      category: verdict.category,
      profileHash: params.profileHash,
    });
  } catch (e) {
    log('warn', 'doh-guard query log failed', { error: String(e) });
  }

  if (
    (verdict.decision === 'SINKHOLE' || verdict.decision === 'NXDOMAIN') &&
    HIGH_PRIORITY_CATEGORIES.has(verdict.category ?? 'custom')
  ) {
    try {
      const shouldAlert = await rateLimit(
        params.env.DB,
        `doh:alert:${verdict.domain}`,
        1,
        ALERT_THROTTLE_SEC,
      );
      if (shouldAlert) {
        const category = verdict.category ?? 'custom';
        const alertId = await createAlert(params.env.DB, { domain: verdict.domain, category });
        const enq = params.deps?.enqueueAlert ?? defaultEnqueueAlert;
        await enq(params.env, {
          alertId,
          domain: verdict.domain,
          qtype: qtypeName,
          category,
          decision: verdict.decision,
        });
      }
    } catch (e) {
      log('warn', 'doh-guard alert enqueue failed', { domain: verdict.domain, error: String(e) });
    }
  }

  return { verdict, sinkholeMode: snapshot.sinkholeMode };
}

async function processWirePacket(
  packet: Uint8Array,
  profileHash: string,
  env: Env,
  deps: DohDeps = {},
): Promise<Response> {
  let query;
  try {
    query = parseDnsQuery(packet);
  } catch (e) {
    const msg = e instanceof DnsFormatError ? e.message : 'Malformed DNS packet';
    return problem(400, msg);
  }

  const { verdict, sinkholeMode } = await evaluateAndLogDoH({
    domain: query.qname,
    qtype: query.qtype,
    profileHash,
    env,
    deps,
  });

  if (verdict.decision === 'DENY') {
    return problem(400, verdict.reason);
  }

  if (verdict.decision === 'SINKHOLE' || verdict.decision === 'NXDOMAIN') {
    const respBytes = synthesizeSinkholeResponse(query, sinkholeMode);
    return new Response(respBytes, {
      status: 200,
      headers: {
        'content-type': 'application/dns-message',
        'cache-control': 'no-store',
        'x-doh-guard-decision': verdict.decision,
      },
    });
  }

  try {
    const upstreamBytes = await forwardDohWire(packet, { fetcher: deps.fetcher });
    return new Response(upstreamBytes, {
      status: 200,
      headers: {
        'content-type': 'application/dns-message',
        'cache-control': 'no-store',
        'x-doh-guard-decision': 'ALLOW',
      },
    });
  } catch (e) {
    if (e instanceof UpstreamSecurityError) return problem(403, e.message);
    if (e instanceof UpstreamFetchError) return problem(e.status, e.message);
    log('warn', 'doh-guard upstream failed', { error: String(e) });
    return problem(502, 'Upstream DoH resolver error');
  }
}

export function createDohWireGetHandler(deps: DohDeps = {}): Handler<Env> {
  return async (req, env) => {
    const profileHash = await enforceDohRateLimit(req, env);
    const dnsParam = new URL(req.url).searchParams.get('dns') ?? '';
    if (!dnsParam) return problem(400, 'Missing dns query parameter');

    let packet: Uint8Array;
    try {
      packet = decodeBase64Url(dnsParam);
    } catch (e) {
      return problem(400, e instanceof DnsFormatError ? e.message : 'Invalid dns parameter');
    }
    return processWirePacket(packet, profileHash, env, deps);
  };
}

export function createDohWirePostHandler(deps: DohDeps = {}): Handler<Env> {
  return async (req, env) => {
    const profileHash = await enforceDohRateLimit(req, env);
    const contentType = (req.headers.get('content-type') ?? '').split(';', 1)[0]?.trim().toLowerCase();
    if (contentType !== 'application/dns-message') {
      return problem(415, 'Unsupported Media Type: expected application/dns-message');
    }
    const declared = Number(req.headers.get('content-length') ?? '0');
    if (declared > MAX_DNS_PACKET_BYTES) {
      return problem(413, `DNS packet exceeds ${MAX_DNS_PACKET_BYTES} bytes`);
    }
    const packet = new Uint8Array(await req.arrayBuffer());
    if (packet.byteLength > MAX_DNS_PACKET_BYTES) {
      return problem(400, `DNS packet exceeds ${MAX_DNS_PACKET_BYTES} bytes`);
    }
    return processWirePacket(packet, profileHash, env, deps);
  };
}

export function createDohJsonResolveHandler(deps: DohDeps = {}): Handler<Env> {
  return async (req, env) => {
    const profileHash = await enforceDohRateLimit(req, env);
    const url = new URL(req.url);
    const rawName = url.searchParams.get('name') ?? '';
    const domain = normalizeDomain(rawName);
    if (!domain) return problem(400, 'Invalid or missing domain name');

    const qtype = parseQtype(url.searchParams.get('type') ?? undefined);
    if (qtype === null) return problem(400, 'Invalid DNS query type');

    const { verdict, sinkholeMode } = await evaluateAndLogDoH({
      domain,
      qtype,
      profileHash,
      env,
      deps,
    });

    if (verdict.decision === 'DENY') return problem(400, verdict.reason);

    if (verdict.decision === 'SINKHOLE' || verdict.decision === 'NXDOMAIN') {
      const body = buildDohJsonSinkholeResponse(domain, qtype, sinkholeMode);
      return json(body, {
        headers: {
          'content-type': 'application/dns-json; charset=utf-8',
          'cache-control': 'no-store',
          'x-doh-guard-decision': verdict.decision,
        },
      });
    }

    try {
      const upstream = await forwardDohJson(domain, qtype, { fetcher: deps.fetcher });
      return json(upstream, {
        headers: {
          'content-type': 'application/dns-json; charset=utf-8',
          'cache-control': 'no-store',
          'x-doh-guard-decision': 'ALLOW',
        },
      });
    } catch (e) {
      if (e instanceof UpstreamSecurityError) return problem(403, e.message);
      if (e instanceof UpstreamFetchError) return problem(e.status, e.message);
      log('warn', 'doh-guard upstream failed', { error: String(e) });
      return problem(502, 'Upstream DoH resolver error');
    }
  };
}

export const handleSimulate: Handler<Env> = async (req, env) => {
  await enforceDohRateLimit(req, env);
  const body = await readJson<{ domain?: unknown; type?: unknown }>(req, 4_096);
  const domain = typeof body.domain === 'string' ? normalizeDomain(body.domain) : null;
  if (!domain) return problem(400, 'Invalid or missing domain name');

  const rawType = typeof body.type === 'string' || typeof body.type === 'number' ? body.type : undefined;
  const qtype = parseQtype(rawType);
  if (qtype === null) return problem(400, 'Invalid DNS query type');

  const snapshot = await loadPolicySnapshot(env);
  const verdict = evaluatePolicy(domain, snapshot);
  return json({
    domain: verdict.domain,
    qtype,
    qtypeName: qtypeToName(qtype),
    decision: verdict.decision,
    matchedRule: verdict.matchedRule,
    category: verdict.category,
    reason: verdict.reason,
    mode: snapshot.mode,
    sinkholeMode: snapshot.sinkholeMode,
  });
};

export const handleAdminDashboard: Handler<Env> = async (req, env) => {
  if (!env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD) {
    return problem(403, 'Cloudflare Access is not configured');
  }
  const identity = await verifyAccess(req, {
    teamDomain: env.ACCESS_TEAM_DOMAIN,
    aud: env.ACCESS_AUD,
  });
  if (!identity.email) {
    return problem(403, 'Cloudflare Access email required');
  }
  const extra = envOf<{ ADMIN_EMAILS?: string }>({ env });
  const allowedEmails = list(extra.ADMIN_EMAILS).map((e) => e.toLowerCase());
  if (allowedEmails.length > 0 && !allowedEmails.includes(identity.email.toLowerCase())) {
    return problem(403, 'Forbidden');
  }

  const [settings, rules, stats24, openAlerts, audits] = await Promise.all([
    getSettings(env.DB),
    countRules(env.DB),
    getStats(env.DB, 24),
    listOpenAlerts(env.DB, 10),
    listRecentAudits(env.DB, 10),
  ]);

  const accept = req.headers.get('accept') ?? '';
  if (accept.includes('application/json')) {
    return json({
      actor: identity.email,
      settings,
      rules,
      stats24,
      openAlerts,
      audits,
    });
  }

  const alertRows = openAlerts
    .map((a) => `<li>#${a.id} <code>${escapeHtml(a.domain)}</code> (${escapeHtml(a.category)})</li>`)
    .join('') || '<li>No open alerts</li>';
  const auditRows = audits
    .map((a) => `<li><code>${escapeHtml(a.action)}</code> ${escapeHtml(a.target)} by ${a.actor_id}</li>`)
    .join('') || '<li>No audit records</li>';

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>DoH Guard Admin</title>
  <style>body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;line-height:1.5}</style>
</head>
<body>
  <h1>DoH Guard — Edge Firewall Summary</h1>
  <p>Authenticated via Cloudflare Access: <code>${escapeHtml(identity.email)}</code></p>
  <ul>
    <li>Mode: <code>${escapeHtml(settings.mode)}</code> (sinkhole: <code>${escapeHtml(settings.sinkholeMode)}</code>)</li>
    <li>Rules: ${rules.total} (blocked: ${rules.blocked}, allowlisted: ${rules.allowed})</li>
    <li>24h queries: ${stats24.total} (${stats24.blocked} blocked, ${(stats24.blockRatio * 100).toFixed(1)}%)</li>
  </ul>
  <h2>Open Alerts</h2>
  <ul>${alertRows}</ul>
  <h2>Recent Audit Log</h2>
  <ul>${auditRows}</ul>
</body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'",
    },
  });
};

export async function syncThreatFeeds(
  c: Pick<BotContext, 'env'>,
  opts: { fetcher?: typeof fetch } = {},
): Promise<{ feedsSynced: number; domainsUpserted: number }> {
  let feedsSynced = 0;
  let domainsUpserted = 0;

  for (const feed of CURATED_FEEDS) {
    try {
      const result = await fetchThreatFeed(feed, { fetcher: opts.fetcher });
      feedsSynced += 1;
      domainsUpserted += await upsertFeedRules(c.env.DB, result.domains, feed.category);
    } catch (e) {
      log('warn', 'doh-guard feed sync failed', { feed: feed.id, error: String(e) });
    }
  }

  await invalidatePolicyCache(c.env);
  await saveFeedSyncMeta(c.env, {
    lastSyncAt: nowSec(),
    feedsSynced,
    domainsUpserted,
  });

  return { feedsSynced, domainsUpserted };
}

export async function sendDohAlert(input: unknown, c: TaskContext): Promise<void> {
  const payload = (input ?? {}) as Partial<DohAlertPayload>;
  if (!payload.domain || !payload.alertId) return;

  const admins = list(c.env.ADMIN_CHAT_IDS).slice(0, ALERT_BATCH_LIMIT);
  if (!admins.length) return;

  const text =
    `<b>DoH Guard Alert #${Number(payload.alertId)}</b>\n` +
    `Domain: <code>${escapeHtml(payload.domain)}</code>\n` +
    `Type: <code>${escapeHtml(payload.qtype ?? 'A')}</code> · Decision: <b>${escapeHtml(payload.decision ?? 'SINKHOLE')}</b>\n` +
    `Category: <code>${escapeHtml(payload.category ?? 'custom')}</code>`;

  const markup = inlineKeyboard([
    [
      { text: 'Allow', data: `doh:allow:${Number(payload.alertId)}` },
      { text: 'Lockdown', data: `doh:lock:${Number(payload.alertId)}` },
      { text: 'Ack', data: `doh:ack:${Number(payload.alertId)}` },
    ],
  ]);

  for (const chatId of admins) {
    try {
      await c.api.sendMessage({
        chat_id: chatId,
        text,
        parse_mode: 'HTML',
        reply_markup: markup,
      });
    } catch (err) {
      if (err instanceof TelegramError && (err.code === 400 || err.code === 403)) {
        log('warn', 'doh-guard alert delivery skipped', { chatId, code: err.code });
        continue;
      }
      log('warn', 'doh-guard alert delivery failed', { chatId, error: String(err) });
    }
  }
}

const getDohStatusEndpoint = defineEndpoint('dohStatus', async (_input: Record<string, unknown>, c: EndpointContext) => {
  const [settings, rules, stats24, meta] = await Promise.all([
    getSettings(c.env.DB),
    countRules(c.env.DB),
    getStats(c.env.DB, 24),
    readFeedSyncMeta(c.env),
  ]);
  return { settings, rules, stats24, lastFeedSync: meta };
});

const simulateEndpoint = defineEndpoint('dohSimulate', async (input: Record<string, unknown>, c: EndpointContext) => {
  const domain = requireValidDomain(typeof input.domain === 'string' ? input.domain : '');
  const snapshot = await loadPolicySnapshot(c.env);
  const verdict = evaluatePolicy(domain, snapshot);
  return { ...verdict, mode: snapshot.mode, sinkholeMode: snapshot.sinkholeMode };
});

export function createDohModule(deps: DohDeps = {}) {
  return defineModule({
    name: 'doh-guard',
    commands: [
      { command: 'check', description: { tr: 'Alan adı politika kontrolü', en: 'Dry-run domain policy check' } },
      { command: 'status', description: { tr: 'DoH Guard durumu', en: 'Firewall mode and 24h status' } },
      { command: 'setup', description: { tr: 'DoH istemci kurulum URLsi', en: 'Personal DoH endpoint & setup guide' } },
      { command: 'block', description: { tr: 'Alan adını engelle', en: 'Block a domain' }, admin: true },
      { command: 'allow', description: { tr: 'Alan adına izin ver', en: 'Allowlist a domain' }, admin: true },
      { command: 'unblock', description: { tr: 'Alan adı kuralını kaldır', en: 'Remove a domain rule' }, admin: true },
      { command: 'rules', description: { tr: 'Aktif kuralları listele', en: 'List active firewall rules' }, admin: true },
      { command: 'mode', description: { tr: 'Güvenlik duvarı modunu seç', en: 'Set firewall mode' }, admin: true },
      { command: 'sinkhole', description: { tr: 'Sinkhole yanıtını seç', en: 'Set sinkhole response mode' }, admin: true },
      { command: 'stats', description: { tr: '24s/7g sorgu istatistikleri', en: 'Query stats (24h/7d)' }, admin: true },
      { command: 'sync', description: { tr: 'Tehdit beslemelerini eşitle', en: 'Sync allow-listed threat feeds' }, admin: true },
      { command: 'audit', description: { tr: 'Son yönetici denetim kayıtları', en: 'Recent admin audit logs' }, admin: true },
    ],
    locales: { tr, en },
    register(r) {
      r.onCommand('check', async (c, cmd) => {
        if (!cmd.args.trim()) return c.reply(c.t('dg_check_usage'));
        const domain = requireValidDomain(cmd.args);
        const snapshot = await loadPolicySnapshot(c.env);
        const verdict = evaluatePolicy(domain, snapshot);
        return c.reply(
          c.t('dg_check_result', {
            domain: escapeHtml(verdict.domain),
            decision: escapeHtml(verdict.decision),
            mode: escapeHtml(snapshot.mode),
            sinkhole: escapeHtml(snapshot.sinkholeMode),
            rule: escapeHtml(verdict.matchedRule ?? 'none'),
            reason: escapeHtml(verdict.reason),
          }),
        );
      });

      r.onCommand('status', async (c) => {
        const [settings, rules, stats24, meta] = await Promise.all([
          getSettings(c.env.DB),
          countRules(c.env.DB),
          getStats(c.env.DB, 24),
          readFeedSyncMeta(c.env),
        ]);
        const ratio = (stats24.blockRatio * 100).toFixed(1);
        const lastSync = meta ? new Date(meta.lastSyncAt * 1000).toISOString().slice(0, 16) + 'Z' : 'never';
        return c.reply(
          c.t('dg_status', {
            mode: escapeHtml(settings.mode),
            sinkhole: escapeHtml(settings.sinkholeMode),
            total: rules.total,
            blocked: rules.blocked,
            allowed: rules.allowed,
            q24: stats24.total,
            b24: stats24.blocked,
            ratio,
            lastSync: escapeHtml(lastSync),
          }),
        );
      });

      r.onCommand('setup', (c) => {
        const base = (c.env.PUBLIC_URL || 'https://REPLACE_WITH_WORKER_URL').replace(/\/$/, '');
        return c.reply(
          c.t('dg_setup', {
            dohUrl: escapeHtml(`${base}/m/doh-guard/dns-query`),
            resolveUrl: escapeHtml(`${base}/m/doh-guard/resolve`),
          }),
        );
      });

      r.onCommand('block', guarded(ownerOnly(), async (c, cmd) => {
        const parts = cmd.args.trim().split(/\s+/).filter(Boolean);
        if (!parts[0]) return c.reply(c.t('dg_block_usage'));
        const domain = requireValidDomain(parts[0]);
        const category = (parts[1] ?? 'custom').toLowerCase().replace(/[^a-z0-9_-]/g, '').slice(0, 32) || 'custom';
        await upsertRule(c.env.DB, {
          domain,
          action: 'block',
          category,
          matchSubdomains: true,
          createdBy: c.userId,
        });
        await recordAudit(c.env.DB, {
          actorId: c.userId ?? 0,
          action: 'block',
          target: domain,
          detail: category,
        });
        await invalidatePolicyCache(c.env);
        return c.reply(c.t('dg_block_ok', { domain: escapeHtml(domain), category: escapeHtml(category) }));
      }));

      r.onCommand('allow', guarded(ownerOnly(), async (c, cmd) => {
        if (!cmd.args.trim()) return c.reply(c.t('dg_allow_usage'));
        const domain = requireValidDomain(cmd.args);
        await upsertRule(c.env.DB, {
          domain,
          action: 'allow',
          category: 'allowlist',
          matchSubdomains: true,
          createdBy: c.userId,
        });
        await recordAudit(c.env.DB, {
          actorId: c.userId ?? 0,
          action: 'allow',
          target: domain,
        });
        await invalidatePolicyCache(c.env);
        return c.reply(c.t('dg_allow_ok', { domain: escapeHtml(domain) }));
      }));

      r.onCommand('unblock', guarded(ownerOnly(), async (c, cmd) => {
        if (!cmd.args.trim()) return c.reply(c.t('dg_unblock_usage'));
        const domain = requireValidDomain(cmd.args);
        const removed = await deleteRule(c.env.DB, domain);
        if (!removed) return c.reply(c.t('dg_unblock_missing', { domain: escapeHtml(domain) }));
        await recordAudit(c.env.DB, {
          actorId: c.userId ?? 0,
          action: 'unblock',
          target: domain,
        });
        await invalidatePolicyCache(c.env);
        return c.reply(c.t('dg_unblock_ok', { domain: escapeHtml(domain) }));
      }));

      r.onCommand('rules', guarded(ownerOnly(), async (c, cmd) => {
        const pageNum = cmd.args.trim() ? requireInt(cmd.args, { min: 1, max: 1000, name: 'page' }) : 1;
        const page = await listRules(c.env.DB, { page: pageNum - 1, size: 10 });
        if (!page.rows.length) return c.reply(c.t('dg_rules_empty'));
        const lines = page.rows.map(
          (row) => `• <code>${escapeHtml(row.domain)}</code> [${escapeHtml(row.action)} / ${escapeHtml(row.category)}]`,
        );
        return c.reply(`${c.t('dg_rules_title', { page: pageNum, total: page.total })}\n\n${lines.join('\n')}`);
      }));

      r.onCommand('mode', guarded(ownerOnly(), async (c, cmd) => {
        if (!cmd.args.trim()) return c.reply(c.t('dg_mode_usage'));
        const mode = validateFirewallMode(cmd.args);
        await setSetting(c.env.DB, 'firewall_mode', mode, c.userId ?? 0);
        await recordAudit(c.env.DB, {
          actorId: c.userId ?? 0,
          action: 'mode',
          target: mode,
        });
        await invalidatePolicyCache(c.env);
        return c.reply(c.t('dg_mode_ok', { mode: escapeHtml(mode) }));
      }));

      r.onCommand('sinkhole', guarded(ownerOnly(), async (c, cmd) => {
        if (!cmd.args.trim()) return c.reply(c.t('dg_sinkhole_usage'));
        const sinkhole = validateSinkholeMode(cmd.args);
        await setSetting(c.env.DB, 'sinkhole_mode', sinkhole, c.userId ?? 0);
        await recordAudit(c.env.DB, {
          actorId: c.userId ?? 0,
          action: 'sinkhole',
          target: sinkhole,
        });
        await invalidatePolicyCache(c.env);
        return c.reply(c.t('dg_sinkhole_ok', { sinkhole: escapeHtml(sinkhole) }));
      }));

      r.onCommand('stats', guarded(ownerOnly(), async (c, cmd) => {
        const arg = cmd.args.trim().toLowerCase() || '24h';
        if (arg !== '24h' && arg !== '7d') throw new UserError('Usage: /stats [24h|7d]');
        const hours = arg === '7d' ? 168 : 24;
        const summary = await getStats(c.env.DB, hours);
        const header = c.t('dg_stats_title', {
          window: escapeHtml(arg),
          total: summary.total,
          allowed: summary.allowed,
          blocked: summary.blocked,
          ratio: (summary.blockRatio * 100).toFixed(1),
        });
        const topLines = summary.topBlocked.length
          ? summary.topBlocked.map((item) => `• <code>${escapeHtml(item.domain)}</code> — ${item.hits}`).join('\n')
          : c.t('dg_stats_none_blocked');
        return c.reply(`${header}\n\n${topLines}`);
      }));

      r.onCommand('sync', guarded(ownerOnly(), async (c) => {
        const res = await syncThreatFeeds(c.core, { fetcher: deps.fetcher });
        await recordAudit(c.env.DB, {
          actorId: c.userId ?? 0,
          action: 'sync',
          target: 'curated-feeds',
          detail: `${res.feedsSynced} feeds, ${res.domainsUpserted} domains`,
        });
        return c.reply(c.t('dg_sync_ok', { feeds: res.feedsSynced, inserted: res.domainsUpserted }));
      }));

      r.onCommand('audit', guarded(ownerOnly(), async (c) => {
        const rows = await listRecentAudits(c.env.DB, 10);
        if (!rows.length) return c.reply(c.t('dg_audit_empty'));
        const lines = rows.map(
          (row) => `• <code>${escapeHtml(row.action)}</code> <code>${escapeHtml(row.target)}</code> (${row.actor_id})`,
        );
        return c.reply(`${c.t('dg_audit_title')}\n\n${lines.join('\n')}`);
      }));

      r.onCallbackPrefix('doh:', async (c, { rest }) => {
        if (!isGlobalAdmin(c)) {
          await c.answer(c.t('admins_only'), { show_alert: true });
          return;
        }
        const [op = '', idRaw = ''] = rest.split(':');
        const alertId = Number(idRaw);
        if (!Number.isInteger(alertId) || alertId < 1 || !['allow', 'lock', 'ack'].includes(op)) {
          await c.answer('Invalid action.', { show_alert: true });
          return;
        }
        const alert = await getAlertById(c.env.DB, alertId);
        if (!alert) {
          await c.answer(c.t('dg_alert_not_found'), { show_alert: true });
          return;
        }

        if (op === 'allow') {
          await upsertRule(c.env.DB, {
            domain: alert.domain,
            action: 'allow',
            category: 'alert-triage',
            matchSubdomains: true,
            createdBy: c.userId,
          });
          await updateAlertStatus(c.env.DB, alertId, 'allowed');
          await recordAudit(c.env.DB, {
            actorId: c.userId ?? 0,
            action: 'triage:allow',
            target: alert.domain,
            detail: `alert #${alertId}`,
          });
          await invalidatePolicyCache(c.env);
          await c.answer('Allowlisted');
          return c.edit(c.t('dg_alert_allowed', { domain: escapeHtml(alert.domain) }));
        }

        if (op === 'lock') {
          await setSetting(c.env.DB, 'firewall_mode', 'lockdown', c.userId ?? 0);
          await updateAlertStatus(c.env.DB, alertId, 'locked');
          await recordAudit(c.env.DB, {
            actorId: c.userId ?? 0,
            action: 'triage:lock',
            target: alert.domain,
            detail: `alert #${alertId}`,
          });
          await invalidatePolicyCache(c.env);
          await c.answer('Lockdown enabled');
          return c.edit(c.t('dg_alert_locked'));
        }

        await updateAlertStatus(c.env.DB, alertId, 'acked');
        await recordAudit(c.env.DB, {
          actorId: c.userId ?? 0,
          action: 'triage:ack',
          target: alert.domain,
          detail: `alert #${alertId}`,
        });
        await c.answer('Acknowledged');
        return c.edit(c.t('dg_alert_acked', { id: alertId, domain: escapeHtml(alert.domain) }));
      });
    },
    routes: [
      { method: 'GET', path: '/dns-query', handler: createDohWireGetHandler(deps) },
      { method: 'POST', path: '/dns-query', handler: createDohWirePostHandler(deps) },
      { method: 'GET', path: '/resolve', handler: createDohJsonResolveHandler(deps) },
      { method: 'POST', path: '/api/simulate', handler: handleSimulate },
      { method: 'GET', path: '/admin', handler: handleAdminDashboard },
    ],
    endpoints: {
      dohStatus: getDohStatusEndpoint,
      dohSimulate: simulateEndpoint,
    },
    schedules: {
      '0 */6 * * *': async (c) => {
        await syncThreatFeeds(c, { fetcher: deps.fetcher });
      },
    },
    tasks: {
      doh_alert: sendDohAlert,
    },
    privacy: {
      tr: tr.dg_privacy ?? '',
      en: en.dg_privacy ?? '',
    },
    async forget(db, userId) {
      await forgetUser(db, userId);
    },
    async cleanup(c) {
      return cleanupOldLogs(c.env.DB, 14);
    },
  });
}

export default createDohModule();

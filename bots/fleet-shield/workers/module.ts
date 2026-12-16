import {
  HttpError,
  TelegramError,
  UserError,
  adminOnly,
  contextFor,
  defineEndpoint,
  defineModule,
  envOf,
  escapeHtml,
  guarded,
  isChatAdmin,
  json,
  list,
  log,
  nowSec,
  paginate,
  paginationKeyboard,
  type AppContext,
  type BotContext,
  type Btn,
  type EndpointContext,
  type TaskContext,
} from '@workers-lab/engine';
import { en, tr } from './locales';
import {
  DEFAULT_TTL_SEC,
  deriveAgentKey,
  formatDuration,
  normalizeTarget,
  parseTtlSec,
  randomHex,
  signAgentMessage,
  signingSecret,
  validateAgentName,
  validateJail,
  verifyAgentRequest,
  type FleetEnv,
} from './net';
import {
  addAllowlist,
  applyBan,
  buildDigestHtml,
  expireStaleBans,
  getBlocklistSnapshot,
  isAllowlisted,
  listAllowlist,
  recordAudit,
  removeAllowlist,
  removeBan,
  type ActiveBanRow,
} from './store';

const BANS_PAGE_SIZE = 5;
const ALERT_BATCH = 25;
const MAX_INGEST_BYTES = 8 * 1024;
const HEARTBEAT_SILENT_SEC = 1800;

interface AgentSummaryRow {
  name: string;
  last_seen_at: number;
  enabled: number;
  events_24h: number;
}

interface CandidateRow {
  id: number;
  ip: string;
  servers_json: string;
  hit_count: number;
  status: string;
  alerted_at: number;
}

interface FleetAlertPayload {
  text: string;
  rows?: Btn[][];
  cursor?: number;
}

function parseServersJson(raw: string): string[] {
  try {
    const arr = JSON.parse(raw) as unknown;
    return Array.isArray(arr) ? arr.map(String) : [];
  } catch {
    return [];
  }
}

async function renderBansPage(c: AppContext, pageNum: number, edit = false): Promise<unknown> {
  const now = nowSec();
  const page = await paginate<ActiveBanRow>(
    c.env.DB,
    'SELECT target, reason, source, created_by, created_at, expires_at FROM fs_bans WHERE active = 1 AND expires_at > ? ORDER BY expires_at ASC',
    [now],
    { page: pageNum, size: BANS_PAGE_SIZE },
  );

  if (!page.rows.length && page.page === 0) {
    return edit ? c.edit(c.t('bans_empty')) : c.reply(c.t('bans_empty'));
  }
  const countRow = await c.env.DB
    .prepare('SELECT COUNT(*) AS n FROM fs_bans WHERE active = 1 AND expires_at > ?')
    .bind(now)
    .first<{ n: number }>();

  const lines = page.rows.map((b) => {
    const left = formatDuration(b.expires_at - now);
    return `• <code>${escapeHtml(b.target)}</code> — ${escapeHtml(left)} left · ${escapeHtml(b.reason)}`;
  });
  const text = `${c.t('bans_title', { count: countRow?.n ?? page.rows.length })}\n\n${lines.join('\n')}`;
  const unbanRows: Btn[][] = page.rows.map((b) => [{ text: `🔓 Unban ${b.target}`, data: `fs:unban:${b.target}` }]);
  const navRows = paginationKeyboard('fs:page:', page);
  const rows = [...unbanRows, ...navRows];

  return edit ? c.edit(text, { rows }) : c.replyWithKeyboard(text, rows);
}

async function subscribeChat(db: D1Database, chatId: number, userId: number, now = nowSec()): Promise<void> {
  await db
    .prepare(
      'INSERT INTO fs_subscribers (chat_id, user_id, created_at) VALUES (?, ?, ?) ' +
        'ON CONFLICT(chat_id) DO UPDATE SET user_id = excluded.user_id',
    )
    .bind(chatId, userId, now)
    .run();
}

export async function correlateIp(input: unknown, c: TaskContext): Promise<void> {
  const { ip } = (input ?? {}) as { ip?: string };
  if (!ip) return;
  const now = nowSec();

  if (await isAllowlisted(c.env.DB, ip)) return;
  const activeBan = await c.env.DB
    .prepare('SELECT target FROM fs_bans WHERE target = ? AND active = 1 AND expires_at > ?')
    .bind(ip, now)
    .first<{ target: string }>();
  if (activeBan) return;

  const dayAgo = now - 86_400;
  const { results: serverRows } = await c.env.DB
    .prepare('SELECT DISTINCT agent_name FROM fs_events WHERE ip = ? AND created_at >= ? ORDER BY agent_name ASC')
    .bind(ip, dayAgo)
    .all<{ agent_name: string }>();
  const hitsRow = await c.env.DB
    .prepare('SELECT COUNT(*) AS n FROM fs_events WHERE ip = ? AND created_at >= ?')
    .bind(ip, dayAgo)
    .first<{ n: number }>();

  const servers = serverRows.map((r) => r.agent_name);
  const hitCount = hitsRow?.n ?? 0;
  if (!servers.length) return;

  await c.env.DB
    .prepare(
      'INSERT INTO fs_candidates (ip, servers_json, hit_count, status, alerted_at, updated_at) ' +
        "VALUES (?, ?, ?, 'pending', 0, ?) " +
        'ON CONFLICT(ip) DO UPDATE SET servers_json = excluded.servers_json, hit_count = excluded.hit_count, ' +
        "updated_at = excluded.updated_at, status = CASE WHEN fs_candidates.status = 'banned' THEN 'pending' ELSE fs_candidates.status END",
    )
    .bind(ip, JSON.stringify(servers), hitCount, now)
    .run();

  const cand = await c.env.DB
    .prepare('SELECT id, ip, servers_json, hit_count, status, alerted_at FROM fs_candidates WHERE ip = ?')
    .bind(ip)
    .first<CandidateRow>();
  if (!cand || cand.status !== 'pending') return;
  if (servers.length < 2 || now - cand.alerted_at < 3600) return;

  await c.env.DB.prepare('UPDATE fs_candidates SET alerted_at = ? WHERE id = ?').bind(now, cand.id).run();

  const text =
    '<b>🚨 Cross-Server Attack Correlated</b>\n' +
    `IP: <code>${escapeHtml(ip)}</code>\n` +
    `Servers (${servers.length}): <code>${escapeHtml(servers.join(', '))}</code>\n` +
    `Events (24h): <b>${hitCount}</b>`;

  const rows: Btn[][] = [
    [
      { text: '🌍 Ban everywhere 24h', data: `fs:ban24:${cand.id}` },
      { text: '⏳ 7 days', data: `fs:ban7d:${cand.id}` },
    ],
    [
      { text: '✅ Ignore', data: `fs:ign:${cand.id}` },
      { text: '🛡 Allow-list', data: `fs:alw:${cand.id}` },
    ],
  ];

  await c.enqueue('fleetAlert', { text, rows } satisfies FleetAlertPayload);
}

async function targetChatIds(db: D1Database, adminChatIds: string): Promise<number[]> {
  const { results } = await db.prepare('SELECT chat_id FROM fs_subscribers').all<{ chat_id: number }>();
  const set = new Set<number>(results.map((r) => r.chat_id));
  for (const raw of list(adminChatIds)) {
    const n = Number(raw);
    if (Number.isSafeInteger(n) && n !== 0) set.add(n);
  }
  return [...set].sort((a, b) => a - b);
}

export async function sendFleetAlert(input: unknown, c: TaskContext): Promise<void> {
  const payload = (input ?? {}) as FleetAlertPayload;
  if (!payload.text) return;

  const cursor = payload.cursor ?? Number.MIN_SAFE_INTEGER;
  const allTargets = await targetChatIds(c.env.DB, c.env.ADMIN_CHAT_IDS);
  const batch = allTargets.filter((id) => id > cursor).slice(0, ALERT_BATCH);
  if (!batch.length) return;

  const replyMarkup = payload.rows
    ? {
        inline_keyboard: payload.rows.map((row) =>
          row.map((b) => ({ text: b.text, callback_data: b.data ?? b.text })),
        ),
      }
    : undefined;

  let last = cursor;
  for (const chatId of batch) {
    try {
      await c.api.sendMessage({
        chat_id: chatId,
        text: payload.text,
        parse_mode: 'HTML',
        link_preview_options: { is_disabled: true },
        ...(replyMarkup ? { reply_markup: replyMarkup } : {}),
      });
    } catch (err) {
      if (err instanceof TelegramError && err.retryAfter) {
        await c.enqueue('fleetAlert', { ...payload, cursor: last }, { delay: err.retryAfter });
        return;
      }
      log('warn', 'fleet-shield alert failed', { chatId, error: String(err) });
    }
    last = chatId;
  }
  if (batch.length === ALERT_BATCH) {
    await c.enqueue('fleetAlert', { ...payload, cursor: last }, { delay: 1 });
  }
}

export async function checkHeartbeats(c: BotContext, now = nowSec()): Promise<string[]> {
  const cutoff = now - HEARTBEAT_SILENT_SEC;
  const { results } = await c.env.DB
    .prepare('SELECT name, last_seen_at FROM fs_agents WHERE enabled = 1 AND last_seen_at > 0 AND last_seen_at < ? AND alerted_offline = 0')
    .bind(cutoff)
    .all<{ name: string; last_seen_at: number }>();

  const silentNames: string[] = [];
  for (const row of results) {
    await c.env.DB.prepare('UPDATE fs_agents SET alerted_offline = 1 WHERE name = ?').bind(row.name).run();
    silentNames.push(row.name);
  }
  if (silentNames.length) {
    const text =
      '<b>⚠️ Fleet Heartbeat Warning</b>\n' +
      `Silent &gt; 30m: <code>${escapeHtml(silentNames.join(', '))}</code>`;
    await c.enqueue('fleetAlert', { text } satisfies FleetAlertPayload);
  }
  return silentNames;
}

export async function runFleetTick(c: BotContext, date = new Date()): Promise<void> {
  const now = Math.floor(date.getTime() / 1000);
  await expireStaleBans(c.env.DB, c.env.CACHE, now);
  if (date.getUTCMinutes() === 0) {
    await checkHeartbeats(c, now);
    if (date.getUTCHours() === 9) {
      const digest = await buildDigestHtml(c.env.DB, now);
      await c.enqueue('fleetAlert', { text: digest } satisfies FleetAlertPayload);
    }
  }
}

async function handleCandidateCallback(
  c: AppContext,
  action: 'ban24' | 'ban7d' | 'ign' | 'alw',
  idRaw: string,
): Promise<unknown> {
  if (!(await isChatAdmin(c))) {
    return c.answer(c.t('admins_only'), { show_alert: true });
  }
  const id = Number(idRaw);
  if (!Number.isInteger(id) || id <= 0) {
    return c.answer(c.t('cb_not_found'), { show_alert: true });
  }
  const cand = await c.env.DB
    .prepare('SELECT id, ip, servers_json, hit_count, status, alerted_at FROM fs_candidates WHERE id = ?')
    .bind(id)
    .first<CandidateRow>();
  if (!cand) return c.answer(c.t('cb_not_found'), { show_alert: true });

  const now = nowSec();
  const actorId = c.userId ?? 0;
  let replyText: string;

  if (action === 'ban24' || action === 'ban7d') {
    const ttlSec = action === 'ban7d' ? 7 * 86_400 : 86_400;
    const servers = parseServersJson(cand.servers_json);
    await applyBan(c.env.DB, c.env.CACHE, {
      target: cand.ip,
      ttlSec,
      reason: `correlated (${servers.length || 1} servers)`,
      source: 'correlation',
      actorId,
      now,
    });
    await c.env.DB.prepare("UPDATE fs_candidates SET status = 'banned', updated_at = ? WHERE id = ?").bind(now, cand.id).run();
    replyText = c.t('cb_decided_ban', { ip: escapeHtml(cand.ip), ttl: formatDuration(ttlSec) });
  } else if (action === 'ign') {
    await c.env.DB.prepare("UPDATE fs_candidates SET status = 'ignored', updated_at = ? WHERE id = ?").bind(now, cand.id).run();
    await recordAudit(c.env.DB, actorId, 'ignore', cand.ip, 'callback', now);
    replyText = c.t('cb_decided_ignore', { ip: escapeHtml(cand.ip) });
  } else {
    const { cidr } = await addAllowlist(c.env.DB, c.env.CACHE, {
      cidr: cand.ip,
      note: 'approved via alert',
      actorId,
      now,
    });
    await c.env.DB.prepare("UPDATE fs_candidates SET status = 'allowed', updated_at = ? WHERE id = ?").bind(now, cand.id).run();
    replyText = c.t('cb_decided_allow', { cidr: escapeHtml(cidr) });
  }

  await c.answer();
  return c.edit(replyText);
}

async function readLimitedText(req: Request, maxBytes: number): Promise<string> {
  const declared = Number(req.headers.get('content-length') ?? '0');
  if (Number.isFinite(declared) && declared > maxBytes) throw new HttpError(413, 'Body too large');
  const text = await req.text();
  if (text.length > maxBytes) throw new HttpError(413, 'Body too large');
  return text;
}

export default defineModule({
  name: 'fleet-shield',
  commands: [
    { command: 'servers', description: { tr: 'Kayıtlı sunucuları ve durumlarını listele', en: 'List registered servers and heartbeats' } },
    { command: 'agent_add', description: { tr: 'Yeni sunucu ekle ve HMAC anahtarı al', en: 'Register a server and issue its HMAC key' }, admin: true },
    { command: 'agent_del', description: { tr: 'Sunucu ajanını sil', en: 'Remove a registered server' }, admin: true },
    { command: 'report', description: { tr: 'Bir sunucudan IP olayı bildir', en: 'Record a server ban event for an IP' }, admin: true },
    { command: 'bans', description: { tr: 'Aktif engelleri listele', en: 'List active fleet bans' } },
    { command: 'ban', description: { tr: 'IP veya CIDR aralığını tüm filoda engelle', en: 'Ban an IP or CIDR across the fleet' }, admin: true },
    { command: 'unban', description: { tr: 'Aktif engeli kaldır', en: 'Remove an active ban' }, admin: true },
    { command: 'allow', description: { tr: 'Korumalı izinli aralığı yönet', en: 'Manage protected allow-list ranges' }, admin: true },
    { command: 'digest', description: { tr: '24 saatlik filo güvenlik özetini al', en: 'Show 24h fleet security digest' } },
  ],
  locales: { tr, en },

  register(r) {
    r.onCommand('servers', async (c) => {
      const now = nowSec();
      const dayAgo = now - 86_400;
      const { results } = await c.env.DB
        .prepare(
          'SELECT a.name, a.last_seen_at, a.enabled, ' +
            '(SELECT COUNT(*) FROM fs_events e WHERE e.agent_name = a.name AND e.created_at >= ?) AS events_24h ' +
            'FROM fs_agents a ORDER BY a.name ASC',
        )
        .bind(dayAgo)
        .all<AgentSummaryRow>();
      if (!results.length) return c.reply(c.t('servers_empty'));

      const lines = results.map((s) => {
        const state =
          s.enabled !== 1
            ? '⛔ disabled'
            : s.last_seen_at === 0
              ? '⚪ awaiting first ping'
              : now - s.last_seen_at <= HEARTBEAT_SILENT_SEC
                ? `🟢 ${formatDuration(now - s.last_seen_at)} ago`
                : `🟡 silent (${formatDuration(now - s.last_seen_at)})`;
        return `• <code>${escapeHtml(s.name)}</code> — ${state} · ${s.events_24h} ev/24h`;
      });
      return c.reply(`${c.t('servers_title')}\n\n${lines.join('\n')}`);
    });

    r.onCommand('agent_add', guarded(adminOnly(), async (c, cmd) => {
      if (!cmd.args.trim()) throw new UserError(c.t('agent_usage'));
      const name = validateAgentName(cmd.args);
      const exists = await c.env.DB.prepare('SELECT name FROM fs_agents WHERE name = ?').bind(name).first();
      if (exists) throw new UserError(c.t('agent_exists', { name: escapeHtml(name) }));

      const secret = signingSecret(envOf<{ FLEET_SIGNING_KEY?: string }>(c));
      if (!secret) throw new UserError('Signing key is not configured on the worker.');

      const keySalt = randomHex(16);
      const agentKey = await deriveAgentKey(secret, name, keySalt);
      const encoder = new TextEncoder();
      const digestBuf = await crypto.subtle.digest('SHA-256', encoder.encode(agentKey));
      const keyHash = [...new Uint8Array(digestBuf)].map((b) => b.toString(16).padStart(2, '0')).join('');
      const now = nowSec();
      const actorId = c.userId ?? 0;

      await c.env.DB
        .prepare('INSERT INTO fs_agents (name, key_salt, key_hash, created_by, created_at) VALUES (?, ?, ?, ?, ?)')
        .bind(name, keySalt, keyHash, actorId, now)
        .run();
      if (c.chatId !== null) await subscribeChat(c.env.DB, c.chatId, actorId, now);
      await recordAudit(c.env.DB, actorId, 'agent_add', name, '', now);

      return c.reply(c.t('agent_added', { name: escapeHtml(name), key: escapeHtml(agentKey) }));
    }));

    r.onCommand('agent_del', guarded(adminOnly(), async (c, cmd) => {
      if (!cmd.args.trim()) throw new UserError(c.t('agent_del_usage'));
      const name = validateAgentName(cmd.args);
      const res = await c.env.DB.prepare('DELETE FROM fs_agents WHERE name = ?').bind(name).run();
      if ((res.meta.changes ?? 0) === 0) throw new UserError(c.t('agent_missing', { name: escapeHtml(name) }));
      await c.env.DB.prepare('DELETE FROM fs_nonces WHERE agent_name = ?').bind(name).run();
      await recordAudit(c.env.DB, c.userId ?? 0, 'agent_del', name);
      return c.reply(c.t('agent_deleted', { name: escapeHtml(name) }));
    }));

    r.onCommand('report', guarded(adminOnly(), async (c, cmd) => {
      const [rawServer = '', rawIp = '', rawJail = 'sshd'] = cmd.args.trim().split(/\s+/);
      if (!rawServer || !rawIp) throw new UserError(c.t('report_usage'));
      const server = validateAgentName(rawServer);
      const norm = normalizeTarget(rawIp, { allowCidr: false, forBan: true });
      const jail = validateJail(rawJail);
      const now = nowSec();

      const agent = await c.env.DB.prepare('SELECT name FROM fs_agents WHERE name = ? AND enabled = 1').bind(server).first();
      if (!agent) throw new UserError(c.t('agent_missing', { name: escapeHtml(server) }));
      if (await isAllowlisted(c.env.DB, norm.target)) {
        return c.reply(c.t('report_allowlisted', { ip: escapeHtml(norm.target) }));
      }

      if (c.chatId !== null) await subscribeChat(c.env.DB, c.chatId, c.userId ?? 0, now);
      await c.env.DB
        .prepare('INSERT INTO fs_events (agent_name, ip, jail, created_at) VALUES (?, ?, ?, ?)')
        .bind(server, norm.target, jail, now)
        .run();
      await c.env.DB.prepare('UPDATE fs_agents SET last_seen_at = ?, alerted_offline = 0 WHERE name = ?').bind(now, server).run();
      await recordAudit(c.env.DB, c.userId ?? 0, 'report', norm.target, `${server}/${jail}`, now);
      await c.core.enqueue('correlateIp', { ip: norm.target });

      return c.reply(
        c.t('report_recorded', {
          server: escapeHtml(server),
          ip: escapeHtml(norm.target),
          jail: escapeHtml(jail),
        }),
      );
    }));

    r.onCommand('bans', async (c) => renderBansPage(c, 0, false));

    r.onCommand('ban', guarded(adminOnly(), async (c, cmd) => {
      const tokens = cmd.args.trim().split(/\s+/).filter(Boolean);
      if (!tokens.length) throw new UserError(c.t('ban_usage'));
      const rawTarget = tokens[0] ?? '';
      let ttlSec = DEFAULT_TTL_SEC;
      let reasonStart = 1;
      if (tokens[1] && /^\d{1,7}(s|m|h|d)?$/i.test(tokens[1])) {
        ttlSec = parseTtlSec(tokens[1]);
        reasonStart = 2;
      }
      const reason = tokens.slice(reasonStart).join(' ') || 'manual ban';
      const { target } = await applyBan(c.env.DB, c.env.CACHE, {
        target: rawTarget,
        ttlSec,
        reason,
        source: 'manual',
        actorId: c.userId ?? 0,
      });
      return c.reply(
        c.t('ban_ok', {
          target: escapeHtml(target),
          ttl: escapeHtml(formatDuration(ttlSec)),
          reason: escapeHtml(reason),
        }),
      );
    }));

    r.onCommand('unban', guarded(adminOnly(), async (c, cmd) => {
      if (!cmd.args.trim()) throw new UserError(c.t('unban_usage'));
      const { target, removed } = await removeBan(c.env.DB, c.env.CACHE, {
        target: cmd.args.trim(),
        actorId: c.userId ?? 0,
      });
      if (!removed) return c.reply(c.t('unban_missing', { target: escapeHtml(target) }));
      return c.reply(c.t('unban_ok', { target: escapeHtml(target) }));
    }));

    r.onCommand('allow', guarded(adminOnly(), async (c, cmd) => {
      const tokens = cmd.args.trim().split(/\s+/).filter(Boolean);
      if (!tokens.length) {
        const rows = await listAllowlist(c.env.DB);
        if (!rows.length) return c.reply(c.t('allow_empty'));
        const lines = rows.map(
          (a) => `• <code>${escapeHtml(a.cidr)}</code>${a.note ? ` — ${escapeHtml(a.note)}` : ''}`,
        );
        return c.reply(`${c.t('allow_title')}\n\n${lines.join('\n')}`);
      }

      if (tokens[0] === 'del' || tokens[0] === 'rm') {
        const rawCidr = tokens[1] ?? '';
        if (!rawCidr) throw new UserError('Usage: /allow del <ip|cidr>');
        const { cidr, removed } = await removeAllowlist(c.env.DB, {
          cidr: rawCidr,
          actorId: c.userId ?? 0,
        });
        return c.reply(c.t(removed ? 'allow_removed' : 'allow_missing', { cidr: escapeHtml(cidr) }));
      }

      const rawCidr = tokens[0] ?? '';
      const note = tokens.slice(1).join(' ');
      const { cidr, deactivatedBans } = await addAllowlist(c.env.DB, c.env.CACHE, {
        cidr: rawCidr,
        note,
        actorId: c.userId ?? 0,
      });
      const deactivated = deactivatedBans > 0 ? ` (${deactivatedBans} overlapping ban(s) deactivated)` : '';
      return c.reply(c.t('allow_added', { cidr: escapeHtml(cidr), deactivated }));
    }));

    r.onCommand('digest', async (c) => c.reply(await buildDigestHtml(c.env.DB, nowSec())));

    r.onCallbackPrefix('fs:ban24:', (c, { rest }) => handleCandidateCallback(c, 'ban24', rest));
    r.onCallbackPrefix('fs:ban7d:', (c, { rest }) => handleCandidateCallback(c, 'ban7d', rest));
    r.onCallbackPrefix('fs:ign:', (c, { rest }) => handleCandidateCallback(c, 'ign', rest));
    r.onCallbackPrefix('fs:alw:', (c, { rest }) => handleCandidateCallback(c, 'alw', rest));

    r.onCallbackPrefix('fs:unban:', async (c, { rest }) => {
      if (!(await isChatAdmin(c))) return c.answer(c.t('admins_only'), { show_alert: true });
      const { target, removed } = await removeBan(c.env.DB, c.env.CACHE, {
        target: rest,
        actorId: c.userId ?? 0,
      });
      await c.answer(removed ? c.t('cb_unbanned', { target }) : c.t('unban_missing', { target }));
      if (removed) return renderBansPage(c, 0, true);
      return null;
    });

    r.onCallbackPrefix('fs:page:', async (c, { rest }) => {
      const page = Number(rest);
      await c.answer();
      return renderBansPage(c, Number.isInteger(page) && page >= 0 ? page : 0, true);
    });
  },

  routes: [
    {
      method: 'POST',
      path: '/ingest',
      handler: async (req, env, ctx) => {
        const rawBody = await readLimitedText(req, MAX_INGEST_BYTES);
        const { agentName } = await verifyAgentRequest(req, rawBody, env as FleetEnv);

        let body: { ip?: unknown; jail?: unknown; heartbeat?: unknown };
        try {
          body = JSON.parse(rawBody) as { ip?: unknown; jail?: unknown; heartbeat?: unknown };
        } catch {
          throw new HttpError(400, 'Body is not valid JSON.');
        }

        if (body.heartbeat === true) {
          return json({ ok: true, agent: agentName, heartbeat: true });
        }

        if (typeof body.ip !== 'string') throw new HttpError(400, 'ip string is required.');
        let target: string;
        let jail: string;
        try {
          target = normalizeTarget(body.ip, { allowCidr: false, forBan: true }).target;
          jail = validateJail(typeof body.jail === 'string' ? body.jail : 'sshd');
        } catch (err) {
          throw new HttpError(400, err instanceof UserError ? err.userMessage : 'Invalid ingest payload.');
        }

        if (await isAllowlisted(env.DB, target)) {
          return json({ ok: true, agent: agentName, ignored: 'allowlisted' });
        }

        const now = nowSec();
        await env.DB
          .prepare('INSERT INTO fs_events (agent_name, ip, jail, created_at) VALUES (?, ?, ?, ?)')
          .bind(agentName, target, jail, now)
          .run();
        await contextFor(env, ctx).enqueue('correlateIp', { ip: target });
        return json({ ok: true, agent: agentName, ip: target, jail, queued: true });
      },
    },
    {
      method: 'GET',
      path: '/blocklist',
      handler: async (req, env) => {
        const pathname = new URL(req.url).pathname;
        const { agentKey } = await verifyAgentRequest(req, `GET:${pathname}`, env as FleetEnv);
        const now = nowSec();
        const snap = await getBlocklistSnapshot(env.DB, env.CACHE, now);
        const ifNoneMatch = (req.headers.get('If-None-Match') ?? '').replace(/"/g, '').trim();
        if (ifNoneMatch && ifNoneMatch === snap.etag) {
          return new Response(null, { status: 304, headers: { etag: `"${snap.etag}"`, 'cache-control': 'no-store' } });
        }
        const body = snap.targets.join('\n');
        const sig = await signAgentMessage(agentKey, `${now}.${snap.etag}.${body}`);
        return new Response(body, {
          status: 200,
          headers: {
            'content-type': 'text/plain; charset=utf-8',
            etag: `"${snap.etag}"`,
            'x-fleet-issued-at': String(now),
            'x-fleet-signature': sig,
            'cache-control': 'no-store',
          },
        });
      },
    },
  ],

  endpoints: {
    fleetStatus: defineEndpoint('fleetStatus', async (_input: Record<string, unknown>, c: EndpointContext) => {
      const now = nowSec();
      const isAdmin = list(c.env.ADMIN_CHAT_IDS).includes(String(c.user.id));
      const [bans, candidates, allowlist, servers] = await Promise.all([
        c.env.DB
          .prepare('SELECT target, reason, source, expires_at FROM fs_bans WHERE active = 1 AND expires_at > ? ORDER BY expires_at ASC LIMIT 25')
          .bind(now)
          .all<{ target: string; reason: string; source: string; expires_at: number }>(),
        c.env.DB
          .prepare("SELECT id, ip, servers_json, hit_count, status, updated_at FROM fs_candidates WHERE status = 'pending' ORDER BY updated_at DESC LIMIT 20")
          .all<{ id: number; ip: string; servers_json: string; hit_count: number; status: string; updated_at: number }>(),
        listAllowlist(c.env.DB),
        c.env.DB
          .prepare('SELECT name, last_seen_at, enabled FROM fs_agents ORDER BY name ASC')
          .all<{ name: string; last_seen_at: number; enabled: number }>(),
      ]);
      return {
        ok: true,
        isAdmin,
        bans: bans.results,
        candidates: candidates.results.map((r) => ({
          id: r.id,
          ip: r.ip,
          servers: parseServersJson(r.servers_json),
          hitCount: r.hit_count,
          status: r.status,
          updatedAt: r.updated_at,
        })),
        allowlist,
        servers: servers.results,
      };
    }),
    fleetDecide: defineEndpoint('fleetDecide', async (input: Record<string, unknown>, c: EndpointContext) => {
      if (!list(c.env.ADMIN_CHAT_IDS).includes(String(c.user.id))) {
        throw new HttpError(403, 'Admins only');
      }
      const action = String(input.action ?? '');
      const target = String(input.target ?? '');
      const now = nowSec();
      try {
        if (action === 'ban') {
          const ttlSec = typeof input.ttlSec === 'number' ? input.ttlSec : DEFAULT_TTL_SEC;
          const res = await applyBan(c.env.DB, c.env.CACHE, {
            target,
            ttlSec,
            reason: String(input.reason ?? 'miniapp decision'),
            source: 'miniapp',
            actorId: c.user.id,
            now,
          });
          return { ok: true, action, target: res.target };
        }
        if (action === 'unban') {
          const res = await removeBan(c.env.DB, c.env.CACHE, { target, actorId: c.user.id, now });
          return { ok: true, action, ...res };
        }
        if (action === 'allow') {
          const res = await addAllowlist(c.env.DB, c.env.CACHE, {
            cidr: target,
            note: String(input.note ?? 'miniapp allow'),
            actorId: c.user.id,
            now,
          });
          return { ok: true, action, ...res };
        }
        if (action === 'ignore') {
          const id = Number(input.candidateId ?? 0);
          if (!Number.isInteger(id) || id <= 0) throw new HttpError(400, 'candidateId required');
          await c.env.DB.prepare("UPDATE fs_candidates SET status = 'ignored', updated_at = ? WHERE id = ?").bind(now, id).run();
          await recordAudit(c.env.DB, c.user.id, 'ignore', target || String(id), 'miniapp', now);
          return { ok: true, action, id };
        }
      } catch (err) {
        if (err instanceof UserError) throw new HttpError(400, err.userMessage);
        throw err;
      }
      throw new HttpError(400, 'Unknown action');
    }),
  },

  tasks: {
    correlateIp,
    fleetAlert: sendFleetAlert,
  },

  schedules: {
    '*/15 * * * *': (c) => runFleetTick(c, new Date()),
  },

  privacy: {
    tr: 'Fleet Shield yalnızca uyarı aboneliği sohbet kimliklerini, sunucu anahtar karmalarını, bildirilen saldırgan IP/jail olaylarını ve denetim kayıtlarını saklar; /forget kullanıcı referanslarınızı temizler.',
    en: 'Fleet Shield stores only alert subscriber chat IDs, server key hashes, reported offending IP/jail events, and decision audit logs; /forget removes your subscription and anonymizes your references.',
  },

  async forget(db, userId) {
    await db.batch([
      db.prepare('DELETE FROM fs_subscribers WHERE user_id = ? OR chat_id = ?').bind(userId, userId),
      db.prepare('UPDATE fs_agents SET created_by = 0 WHERE created_by = ?').bind(userId),
      db.prepare('UPDATE fs_bans SET created_by = 0 WHERE created_by = ?').bind(userId),
      db.prepare('UPDATE fs_allowlist SET created_by = 0 WHERE created_by = ?').bind(userId),
      db.prepare('UPDATE fs_audit_log SET actor_id = 0 WHERE actor_id = ?').bind(userId),
    ]);
  },

  async cleanup(c) {
    const now = nowSec();
    const keep30d = now - 30 * 86_400;
    const [events, nonces, bans, candidates] = await c.env.DB.batch([
      c.env.DB.prepare('DELETE FROM fs_events WHERE created_at < ?').bind(keep30d),
      c.env.DB.prepare('DELETE FROM fs_nonces WHERE expires_at <= ?').bind(now),
      c.env.DB.prepare('DELETE FROM fs_bans WHERE active = 0 AND expires_at < ?').bind(keep30d),
      c.env.DB.prepare("DELETE FROM fs_candidates WHERE status != 'pending' AND updated_at < ?").bind(keep30d),
    ]);
    return {
      events: events?.meta.changes ?? 0,
      nonces: nonces?.meta.changes ?? 0,
      bans: bans?.meta.changes ?? 0,
      candidates: candidates?.meta.changes ?? 0,
    };
  },
});

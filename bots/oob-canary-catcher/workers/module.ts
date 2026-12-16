import {
  defineEndpoint, defineModule, escapeHtml, guarded, hex, hmacSha256, inlineKeyboard, isGlobalAdmin, json, list, log,
  nowSec, ownerOnly, problem, TelegramError, UserError,
  type BotContext, type EndpointContext, type Env, type TaskContext,
} from '@workers-lab/engine';
import { en, tr } from './locales';
import {
  buildDecoyPayload, CANARY_KINDS, isTargetInScope, isValidTokenId, normalizeScopeEntry,
  randomTokenId, sanitizeBodyPreview, sanitizeForensicHeaders, type CanaryKind,
} from './scope';

const TOKEN_TTL_SEC = 7 * 86_400;
const KV_CACHE_TTL_SEC = 86_400;
const KV_TOKEN_PREFIX = 'oob:tok:';
const MAX_HITS_PER_TOKEN = 200;

export interface OobTokenRow {
  token_id: string;
  chat_id: number;
  kind: string;
  label: string;
  scope_target: string;
  decoy_value: string;
  active: number;
  hit_count: number;
  created_at: number;
  expires_at: number;
}

export interface OobHitRow {
  id: number;
  token_id: string;
  chat_id: number;
  method: string;
  path: string;
  ip_hash: string;
  user_agent: string;
  headers_json: string;
  body_preview: string;
  created_at: number;
}

export interface OobAlertPayload {
  chatId: number;
  hitId: number;
  tokenId: string;
  kind: string;
  label: string;
  scopeTarget: string;
  method: string;
  path: string;
  ipHash: string;
  userAgent: string;
}

/** KV allows 1,000 writes/day: catch refused writes so D1 remains authoritative. */
async function tryCacheToken(cache: KVNamespace, tokenId: string, meta: { chatId: number; expiresAt: number }): Promise<void> {
  try {
    await cache.put(`${KV_TOKEN_PREFIX}${tokenId}`, JSON.stringify(meta), { expirationTtl: KV_CACHE_TTL_SEC });
  } catch (err) {
    log('warn', 'oob-canary-catcher kv put skipped', { tokenId, error: String(err) });
  }
}

async function tryDeleteCachedToken(cache: KVNamespace, tokenId: string): Promise<void> {
  try {
    await cache.delete(`${KV_TOKEN_PREFIX}${tokenId}`);
  } catch (err) {
    log('warn', 'oob-canary-catcher kv delete skipped', { tokenId, error: String(err) });
  }
}

async function listScopes(db: D1Database, chatId: number): Promise<string[]> {
  const { results } = await db
    .prepare('SELECT target FROM oob_scopes WHERE chat_id = ? ORDER BY created_at DESC')
    .bind(chatId)
    .all<{ target: string }>();
  return results.map((r) => r.target);
}

async function recordAudit(
  db: D1Database,
  actorId: number,
  action: string,
  target: string,
  detail: string,
): Promise<void> {
  await db
    .prepare('INSERT INTO oob_audit_log (actor_id, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?)')
    .bind(actorId, action, target.slice(0, 120), detail.slice(0, 240), nowSec())
    .run();
}

function callbackUrlFor(env: Env, tokenId: string): string {
  const base = (env.PUBLIC_URL || 'https://example.workers.dev').replace(/\/+$/, '');
  return `${base}/m/oob-canary-catcher/c/${tokenId}`;
}

/**
 * Passive HTTP OOB interaction catcher mounted at `/m/oob-canary-catcher/c/:tokenId`.
 * Fail-closed: rejects malformed, unknown, inactive, expired, or out-of-scope tokens.
 */
export async function handleOobCallback(
  req: Request,
  env: Env,
  _ctx: ExecutionContext,
  params: Record<string, string>,
): Promise<Response> {
  const tokenId = (params['tokenId'] ?? '').trim().toLowerCase();
  if (!isValidTokenId(tokenId)) {
    return problem(404, 'Not found');
  }

  const token = await env.DB
    .prepare(
      'SELECT token_id, chat_id, kind, label, scope_target, decoy_value, active, hit_count, created_at, expires_at ' +
      'FROM oob_tokens WHERE token_id = ?',
    )
    .bind(tokenId)
    .first<OobTokenRow>();

  const now = nowSec();
  if (!token || token.active !== 1 || token.expires_at < now) {
    return problem(404, 'Not found');
  }

  // Fail-closed scope re-verification: if the admin cleared or removed the scope, refuse without D1 write flood.
  const scopes = await listScopes(env.DB, token.chat_id);
  if (!isTargetInScope(token.scope_target, scopes)) {
    log('warn', 'oob-canary-catcher callback refused (out of scope)', { tokenId, target: token.scope_target });
    return problem(403, 'Target out of scope');
  }

  // Atomic bounded increment: enforces active, unexpired, and MAX_HITS_PER_TOKEN under concurrency.
  const incRes = await env.DB
    .prepare('UPDATE oob_tokens SET hit_count = hit_count + 1 WHERE token_id = ? AND active = 1 AND expires_at >= ? AND hit_count < ?')
    .bind(tokenId, now, MAX_HITS_PER_TOKEN)
    .run();
  if (!incRes.meta?.changes) {
    return problem(429, 'Token hit quota reached or token inactive');
  }

  const rawIp = req.headers.get('cf-connecting-ip') ?? req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ?? 'unknown';
  const hmacKey = env.TELEGRAM_WEBHOOK_SECRET || tokenId;
  const ipHash = hex(await hmacSha256(hmacKey, `${tokenId}:${rawIp}`)).slice(0, 16);
  const userAgent = (req.headers.get('user-agent') ?? 'unknown').slice(0, 160);
  const headersJson = JSON.stringify(sanitizeForensicHeaders(req.headers));
  const url = new URL(req.url);
  const path = `${url.pathname}${url.search}`.slice(0, 240);

  let bodyPreview = '';
  if ((req.method === 'POST' || req.method === 'PUT') && req.body) {
    try {
      const reader = req.body.getReader();
      const chunk = await reader.read();
      await reader.cancel().catch(() => null);
      if (chunk.value) {
        const sliced = chunk.value.slice(0, 2048);
        bodyPreview = sanitizeBodyPreview(new TextDecoder().decode(sliced));
      }
    } catch {
      bodyPreview = '';
    }
  }

  const insertRes = await env.DB
    .prepare(
      'INSERT INTO oob_hits (token_id, chat_id, method, path, ip_hash, user_agent, headers_json, body_preview, created_at) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
    )
    .bind(tokenId, token.chat_id, req.method, path, ipHash, userAgent, headersJson, bodyPreview, now)
    .run();

  const hitId = Number(insertRes.meta?.last_row_id ?? 0);
  await recordAudit(env.DB, token.chat_id, 'oob_hit', token.scope_target, `token=${tokenId} method=${req.method} ip=${ipHash}`);

  if (env.TASKS) {
    const payload: OobAlertPayload = {
      chatId: token.chat_id,
      hitId,
      tokenId,
      kind: token.kind,
      label: token.label,
      scopeTarget: token.scope_target,
      method: req.method,
      path,
      ipHash,
      userAgent,
    };
    await env.TASKS.send({
      name: 'oob_alert',
      input: payload,
      enqueuedAt: now,
    });
  }

  return json({ ok: true, id: tokenId.slice(0, 6) });
}

export async function sendOobAlert(input: unknown, c: TaskContext): Promise<void> {
  const alert = (input ?? {}) as Partial<OobAlertPayload>;
  if (!alert.chatId || !alert.tokenId) return;

  // Verify the hit was not already deleted by /forget before delivering the alert.
  if (alert.hitId && c.env?.DB) {
    const exists = await c.env.DB.prepare('SELECT id FROM oob_hits WHERE id = ? AND chat_id = ?').bind(alert.hitId, alert.chatId).first();
    if (!exists) return;
  }

  const text =
    `<b>OOB Interaction Captured</b>\n` +
    `Token: <code>${escapeHtml(alert.tokenId)}</code> (${escapeHtml(alert.kind ?? 'oob_url')})\n` +
    `Label: ${escapeHtml(alert.label ?? '-')}\n` +
    `Scope: <code>${escapeHtml(alert.scopeTarget ?? '-')}</code>\n` +
    `Request: <code>${escapeHtml(alert.method ?? 'GET')} ${escapeHtml(alert.path ?? '/')}</code>\n` +
    `Source IP hash: <code>${escapeHtml(alert.ipHash ?? '-')}</code>\n` +
    `UA: <code>${escapeHtml(alert.userAgent ?? '-')}</code>`;

  const buttons = [
    [
      ...(alert.hitId ? [{ text: 'Inspect Hit', data: `oob:inspect:${alert.hitId}` }] : []),
      { text: 'Revoke Token', data: `oob:revoke:${alert.tokenId}` },
    ],
  ];

  try {
    await c.api.sendMessage({
      chat_id: alert.chatId,
      text,
      parse_mode: 'HTML',
      reply_markup: inlineKeyboard(buttons),
    });
  } catch (err) {
    if (err instanceof TelegramError && err.retryAfter) {
      await c.enqueue('oob_alert', alert, { delay: err.retryAfter });
      return;
    }
    log('warn', 'oob-canary-catcher alert failed', { chatId: alert.chatId, error: String(err) });
  }
}

const dashboardEndpoint = defineEndpoint('dashboard', async (_input: Record<string, unknown>, c: EndpointContext) => {
  if (!list(c.env.ADMIN_CHAT_IDS).includes(String(c.user.id))) {
    throw new UserError('Admins only.');
  }
  const scopes = await listScopes(c.env.DB, c.user.id);
  const { results: tokens } = await c.env.DB
    .prepare(
      'SELECT token_id, kind, label, scope_target, active, hit_count, created_at, expires_at ' +
      'FROM oob_tokens WHERE chat_id = ? ORDER BY created_at DESC LIMIT 20',
    )
    .bind(c.user.id)
    .all();
  const { results: hits } = await c.env.DB
    .prepare(
      'SELECT id, token_id, method, path, ip_hash, user_agent, created_at ' +
      'FROM oob_hits WHERE chat_id = ? ORDER BY created_at DESC LIMIT 20',
    )
    .bind(c.user.id)
    .all();
  return { scopes, tokens, hits };
});

export default defineModule({
  name: 'oob-canary-catcher',
  commands: [
    { command: 'scope', description: { tr: 'Yetkili kapsamı yönet (add/del/list)', en: 'Manage authorized scope (add/del/list)' }, admin: true },
    { command: 'mint', description: { tr: 'Kapsam içi OOB callback URL üret', en: 'Mint an in-scope OOB callback URL' }, admin: true },
    { command: 'canary', description: { tr: 'Canary honeytoken üret', en: 'Generate a decoy canary honeytoken' }, admin: true },
    { command: 'hits', description: { tr: 'Yakalanan OOB etkileşimlerini listele', en: 'List captured OOB interactions' }, admin: true },
    { command: 'revoke', description: { tr: 'Token veya canary iptal et', en: 'Revoke a token or canary' }, admin: true },
    { command: 'audit', description: { tr: 'Denetim kaydını görüntüle', en: 'View recent audit log' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('scope', guarded(ownerOnly(), async (c, cmd) => {
      if (c.chatId == null || c.userId == null || c.chatId !== c.userId) {
        throw new UserError('Run sensitive OOB commands in a private chat with the bot.');
      }
      const parts = cmd.args.trim().split(/\s+/).filter(Boolean);
      const action = (parts[0] ?? 'list').toLowerCase();

      if (action === 'list') {
        const scopes = await listScopes(c.env.DB, c.chatId);
        if (!scopes.length) return c.reply(c.t('scope_empty'));
        const lines = scopes.map((s) => `• <code>${escapeHtml(s)}</code>`);
        return c.reply(`${c.t('scope_list_title')}\n\n${lines.join('\n')}`);
      }

      if (action === 'add' && parts[1]) {
        const { target, kind } = normalizeScopeEntry(parts[1]);
        await c.env.DB
          .prepare('INSERT OR IGNORE INTO oob_scopes (chat_id, target, kind, created_at) VALUES (?, ?, ?, ?)')
          .bind(c.chatId, target, kind, nowSec())
          .run();
        await recordAudit(c.env.DB, c.userId ?? c.chatId, 'scope_add', target, `kind=${kind}`);
        return c.reply(c.t('scope_added', { target: escapeHtml(target), kind }));
      }

      if (action === 'del' && parts[1]) {
        const { target } = normalizeScopeEntry(parts[1]);
        await c.env.DB
          .prepare('DELETE FROM oob_scopes WHERE chat_id = ? AND target = ?')
          .bind(c.chatId, target)
          .run();
        await recordAudit(c.env.DB, c.userId ?? c.chatId, 'scope_del', target, 'removed');
        return c.reply(c.t('scope_deleted', { target: escapeHtml(target) }));
      }

      throw new UserError(c.t('scope_usage'));
    }));

    r.onCommand('mint', guarded(ownerOnly(), async (c, cmd) => {
      if (c.chatId == null || c.userId == null || c.chatId !== c.userId) {
        throw new UserError('Run sensitive OOB commands in a private chat with the bot.');
      }
      const parts = cmd.args.trim().split(/\s+/).filter(Boolean);
      const rawTarget = parts[0];
      if (!rawTarget) throw new UserError(c.t('mint_usage'));

      const scopes = await listScopes(c.env.DB, c.chatId);
      if (!scopes.length) {
        await recordAudit(c.env.DB, c.userId, 'mint_denied_empty_scope', rawTarget, 'empty scope');
        throw new UserError(c.t('scope_empty'));
      }

      const { target } = normalizeScopeEntry(rawTarget);
      if (!isTargetInScope(target, scopes)) {
        await recordAudit(c.env.DB, c.userId ?? c.chatId, 'mint_denied_scope', target, 'out of scope');
        throw new UserError(c.t('scope_denied', { target: escapeHtml(target) }));
      }

      const label = parts.slice(1).join(' ').slice(0, 60) || 'oob-probe';
      const tokenId = randomTokenId(16);
      const now = nowSec();
      const expiresAt = now + TOKEN_TTL_SEC;
      const url = callbackUrlFor(c.env, tokenId);

      await c.env.DB
        .prepare(
          'INSERT INTO oob_tokens (token_id, chat_id, kind, label, scope_target, decoy_value, active, hit_count, created_at, expires_at) ' +
          'VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?, ?)',
        )
        .bind(tokenId, c.chatId, 'oob_url', label, target, url, now, expiresAt)
        .run();
      await tryCacheToken(c.env.CACHE, tokenId, { chatId: c.chatId, expiresAt });
      await recordAudit(c.env.DB, c.userId ?? c.chatId, 'mint_oob', target, `token=${tokenId}`);

      return c.replyWithKeyboard(
        c.t('mint_ok', { tokenId, target: escapeHtml(target), url: escapeHtml(url) }),
        [[{ text: 'Revoke', data: `oob:revoke:${tokenId}` }]],
      );
    }));

    r.onCommand('canary', guarded(ownerOnly(), async (c, cmd) => {
      if (c.chatId == null || c.userId == null || c.chatId !== c.userId) {
        throw new UserError('Run sensitive OOB commands in a private chat with the bot.');
      }
      const parts = cmd.args.trim().split(/\s+/).filter(Boolean);
      const kind = (parts[0] ?? '').toLowerCase() as CanaryKind;
      const rawTarget = parts[1];
      if (!rawTarget || !CANARY_KINDS.includes(kind) || kind === 'oob_url') {
        throw new UserError(c.t('canary_usage'));
      }

      const scopes = await listScopes(c.env.DB, c.chatId);
      if (!scopes.length) {
        await recordAudit(c.env.DB, c.userId, 'canary_denied_empty_scope', rawTarget, `kind=${kind}`);
        throw new UserError(c.t('scope_empty'));
      }

      const { target } = normalizeScopeEntry(rawTarget);
      if (!isTargetInScope(target, scopes)) {
        await recordAudit(c.env.DB, c.userId ?? c.chatId, 'canary_denied_scope', target, `kind=${kind}`);
        throw new UserError(c.t('scope_denied', { target: escapeHtml(target) }));
      }

      const label = parts.slice(2).join(' ').slice(0, 60) || `${kind}-decoy`;
      const tokenId = randomTokenId(16);
      const now = nowSec();
      const expiresAt = now + TOKEN_TTL_SEC;
      const url = callbackUrlFor(c.env, tokenId);
      const decoy = buildDecoyPayload(kind, tokenId, url);

      await c.env.DB
        .prepare(
          'INSERT INTO oob_tokens (token_id, chat_id, kind, label, scope_target, decoy_value, active, hit_count, created_at, expires_at) ' +
          'VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?, ?)',
        )
        .bind(tokenId, c.chatId, kind, label, target, decoy, now, expiresAt)
        .run();
      await tryCacheToken(c.env.CACHE, tokenId, { chatId: c.chatId, expiresAt });
      await recordAudit(c.env.DB, c.userId ?? c.chatId, 'mint_canary', target, `kind=${kind} token=${tokenId}`);

      return c.replyWithKeyboard(
        c.t('canary_ok', { kind, tokenId, target: escapeHtml(target), decoy: escapeHtml(decoy) }),
        [[{ text: 'Revoke', data: `oob:revoke:${tokenId}` }]],
      );
    }));

    r.onCommand('hits', guarded(ownerOnly(), async (c, cmd) => {
      if (c.chatId == null || c.userId == null || c.chatId !== c.userId) {
        throw new UserError('Run sensitive OOB commands in a private chat with the bot.');
      }
      const filterToken = cmd.args.trim().toLowerCase();
      const query = filterToken && isValidTokenId(filterToken)
        ? c.env.DB.prepare(
            'SELECT id, token_id, method, path, ip_hash, user_agent, created_at FROM oob_hits WHERE chat_id = ? AND token_id = ? ORDER BY created_at DESC LIMIT 8',
          ).bind(c.chatId, filterToken)
        : c.env.DB.prepare(
            'SELECT id, token_id, method, path, ip_hash, user_agent, created_at FROM oob_hits WHERE chat_id = ? ORDER BY created_at DESC LIMIT 8',
          ).bind(c.chatId);

      const { results } = await query.all<OobHitRow>();
      if (!results.length) return c.reply(c.t('hits_empty'));

      const lines = results.map(
        (h) => `• #${h.id} <code>${escapeHtml(h.token_id.slice(0, 8))}</code> ${escapeHtml(h.method)} <code>${escapeHtml(h.ip_hash)}</code>`,
      );
      const kb = results.slice(0, 5).map((h) => [
        { text: `Inspect #${h.id}`, data: `oob:inspect:${h.id}` },
        { text: `Revoke ${h.token_id.slice(0, 6)}`, data: `oob:revoke:${h.token_id}` },
      ]);
      return c.replyWithKeyboard(`${c.t('hits_title')}\n\n${lines.join('\n')}`, kb);
    }));

    r.onCommand('revoke', guarded(ownerOnly(), async (c, cmd) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const tokenId = cmd.args.trim().toLowerCase();
      if (!isValidTokenId(tokenId)) throw new UserError(c.t('revoke_usage'));

      const res = await c.env.DB
        .prepare('UPDATE oob_tokens SET active = 0 WHERE token_id = ? AND chat_id = ?')
        .bind(tokenId, c.chatId)
        .run();
      await tryDeleteCachedToken(c.env.CACHE, tokenId);
      await recordAudit(c.env.DB, c.userId ?? c.chatId, 'revoke_token', tokenId, 'manual');

      if (!res.meta?.changes) return c.reply(c.t('revoke_missing', { tokenId }));
      return c.reply(c.t('revoke_ok', { tokenId }));
    }));

    r.onCommand('audit', guarded(ownerOnly(), async (c) => {
      if (c.chatId == null || c.userId == null || c.chatId !== c.userId) {
        throw new UserError('Run sensitive OOB commands in a private chat with the bot.');
      }
      const { results } = await c.env.DB
        .prepare('SELECT action, target, detail, created_at FROM oob_audit_log WHERE actor_id = ? ORDER BY created_at DESC LIMIT 10')
        .bind(c.userId ?? c.chatId)
        .all<{ action: string; target: string; detail: string; created_at: number }>();

      if (!results.length) return c.reply(c.t('audit_empty'));
      const lines = results.map(
        (a) => `• <b>${escapeHtml(a.action)}</b> <code>${escapeHtml(a.target)}</code> — ${escapeHtml(a.detail)}`,
      );
      return c.reply(`${c.t('audit_title')}\n\n${lines.join('\n')}`);
    }));

    r.onCallbackPrefix('oob:inspect:', async (c, { rest }) => {
      if (!isGlobalAdmin(c)) return c.answer(c.t('admins_only'), { show_alert: true });
      const hitId = Number(rest);
      if (!Number.isInteger(hitId) || hitId <= 0 || c.chatId == null) {
        return c.answer(c.t('hit_not_found'), { show_alert: true });
      }
      const hit = await c.env.DB
        .prepare('SELECT * FROM oob_hits WHERE id = ? AND chat_id = ?')
        .bind(hitId, c.chatId)
        .first<OobHitRow>();
      if (!hit) return c.answer(c.t('hit_not_found'), { show_alert: true });

      await c.answer();
      return c.reply(
        `<b>Hit #${hit.id}</b>\n` +
        `Token: <code>${escapeHtml(hit.token_id)}</code>\n` +
        `Method: <code>${escapeHtml(hit.method)}</code>\n` +
        `Path: <code>${escapeHtml(hit.path)}</code>\n` +
        `IP Hash: <code>${escapeHtml(hit.ip_hash)}</code>\n` +
        `UA: <code>${escapeHtml(hit.user_agent)}</code>\n` +
        `Headers: <code>${escapeHtml(hit.headers_json.slice(0, 400))}</code>\n` +
        (hit.body_preview ? `Body: <code>${escapeHtml(hit.body_preview)}</code>` : ''),
      );
    });

    r.onCallbackPrefix('oob:revoke:', async (c, { rest }) => {
      if (!isGlobalAdmin(c)) return c.answer(c.t('admins_only'), { show_alert: true });
      const tokenId = rest.trim().toLowerCase();
      if (!isValidTokenId(tokenId) || c.chatId == null) {
        return c.answer('Invalid token.', { show_alert: true });
      }
      await c.env.DB
        .prepare('UPDATE oob_tokens SET active = 0 WHERE token_id = ? AND chat_id = ?')
        .bind(tokenId, c.chatId)
        .run();
      await tryDeleteCachedToken(c.env.CACHE, tokenId);
      await recordAudit(c.env.DB, c.userId ?? c.chatId, 'revoke_token', tokenId, 'callback');
      await c.answer('Revoked.');
      return c.reply(c.t('revoke_ok', { tokenId }));
    });
  },
  routes: [
    { method: 'GET', path: '/c/:tokenId', handler: handleOobCallback },
    { method: 'POST', path: '/c/:tokenId', handler: handleOobCallback },
  ],
  tasks: {
    oob_alert: sendOobAlert,
  },
  endpoints: {
    dashboard: dashboardEndpoint,
  },
  privacy: {
    tr: 'oob-canary-catcher yalnızca yetkili kapsam listesini, ürettiğiniz OOB/canary tokenlarını, yakalanan etkileşimlerin özet metadata/hash kayıtlarını (7 gün) ve denetim günlüğünü saklar. /forget tüm kayıtları siler.',
    en: 'oob-canary-catcher stores only your authorized scope list, minted OOB/canary tokens, minimized/hashed interaction metadata (7-day retention), and audit logs. /forget deletes all records.',
  },
  async forget(db, userId) {
    await db.prepare('DELETE FROM oob_hits WHERE chat_id = ?').bind(userId).run();
    await db.prepare('DELETE FROM oob_tokens WHERE chat_id = ?').bind(userId).run();
    await db.prepare('DELETE FROM oob_scopes WHERE chat_id = ?').bind(userId).run();
    await db.prepare('DELETE FROM oob_audit_log WHERE actor_id = ?').bind(userId).run();
  },
  async cleanup(c: BotContext) {
    const now = nowSec();
    const cutoff = now - TOKEN_TTL_SEC;
    const h = await c.env.DB.prepare('DELETE FROM oob_hits WHERE created_at < ?').bind(cutoff).run();
    const t = await c.env.DB.prepare('DELETE FROM oob_tokens WHERE expires_at < ?').bind(now).run();
    const a = await c.env.DB.prepare('DELETE FROM oob_audit_log WHERE created_at < ?').bind(cutoff).run();
    return {
      deletedHits: Number(h.meta?.changes ?? 0),
      deletedTokens: Number(t.meta?.changes ?? 0),
      deletedAudits: Number(a.meta?.changes ?? 0),
    };
  },
});

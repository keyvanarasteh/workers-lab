import {
  BotApi, defineEndpoint, defineModule, escapeHtml, guarded, hex, hmacSha256, inlineKeyboard,
  isGlobalAdmin, json, list, log, nowSec, ownerOnly, problem, readJson, safeEqual, sha256Hex,
  TelegramError, UserError,
  type BotContext, type EndpointContext, type Env, type TaskContext,
} from '@workers-lab/engine';
import { en, tr } from './locales';
import {
  buildDecoyPayload, CANARY_KINDS, findMatchingScope, isValidTokenId, normalizeScopeEntry,
  randomTokenId, sanitizeBodyPreview, sanitizeForensicHeaders, type CanaryKind,
} from './scope';

const TOKEN_TTL_SEC = 7 * 86_400;
const MAX_HITS_PER_TOKEN = 200;
const MAX_ALERT_ATTEMPTS = 3;
const DEDUP_WINDOW_SEC = 15;
const BRIDGE_CHAT_NAMESPACE = -900_000_000;

/** Per-owner mutex serializing concurrent mint, scope removal, revoke, callback capture, and /forget. */
const ownerMutexes = new Map<number, Promise<unknown>>();
async function withOwnerMutex<T>(ownerId: number, fn: () => Promise<T>): Promise<T> {
  const prev = ownerMutexes.get(ownerId) ?? Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  const tail = prev.then(() => gate, () => gate);
  ownerMutexes.set(ownerId, tail);
  await prev.catch(() => null);
  try {
    return await fn();
  } finally {
    release();
    if (ownerMutexes.get(ownerId) === tail) ownerMutexes.delete(ownerId);
  }
}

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
  pull_key_hash?: string | null;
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
  dedup_key?: string | null;
  alerted?: number;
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
  attempt?: number;
}

async function listScopes(db: D1Database, chatId: number): Promise<string[]> {
  const { results } = await db
    .prepare('SELECT target FROM oob_scopes WHERE chat_id = ? ORDER BY created_at DESC')
    .bind(chatId)
    .all<{ target: string }>();
  return results.map((r) => r.target);
}

function auditStmt(db: D1Database, actorId: number, action: string, target: string, detail: string) {
  return db
    .prepare('INSERT INTO oob_audit_log (actor_id, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?)')
    .bind(actorId, action, target.slice(0, 120), detail.slice(0, 240), nowSec());
}

async function recordAudit(
  db: D1Database,
  actorId: number,
  action: string,
  target: string,
  detail: string,
): Promise<void> {
  await auditStmt(db, actorId, action, target, detail).run();
}

function callbackUrlFor(env: Env, tokenId: string): string {
  const base = (env.PUBLIC_URL || 'https://example.workers.dev').replace(/\/+$/, '');
  return `${base}/m/oob-canary-catcher/c/${tokenId}`;
}

function formatAlertHtml(alert: Partial<OobAlertPayload>): { text: string; buttons: { text: string; data: string }[][] } {
  const text =
    `<b>OOB Interaction Captured</b>\n` +
    `Token: <code>${escapeHtml(alert.tokenId ?? '')}</code> (${escapeHtml(alert.kind ?? 'oob_url')})\n` +
    `Label: ${escapeHtml(alert.label ?? '-')}\n` +
    `Scope: <code>${escapeHtml(alert.scopeTarget ?? '-')}</code>\n` +
    `Request: <code>${escapeHtml(alert.method ?? 'GET')} ${escapeHtml(alert.path ?? '/')}</code>\n` +
    `Source IP hash: <code>${escapeHtml(alert.ipHash ?? '-')}</code>\n` +
    `UA: <code>${escapeHtml(alert.userAgent ?? '-')}</code>`;

  const buttons = [
    [
      ...(alert.hitId ? [{ text: 'Inspect Hit', data: `oob:inspect:${alert.hitId}` }] : []),
      { text: 'Revoke Token', data: `oob:revoke:${alert.tokenId ?? ''}` },
    ],
  ];
  return { text, buttons };
}

async function dispatchAlert(env: Env, payload: OobAlertPayload, now: number): Promise<void> {
  if (env.TASKS) {
    try {
      await env.TASKS.send({ name: 'oob_alert', input: payload, enqueuedAt: now });
      return;
    } catch (err) {
      log('warn', 'oob-canary-catcher queue send failed, attempting direct fallback', { tokenId: payload.tokenId, error: String(err) });
    }
  }
  if (env.TELEGRAM_BOT_TOKEN) {
    try {
      const { text, buttons } = formatAlertHtml(payload);
      await new BotApi(env.TELEGRAM_BOT_TOKEN).sendMessage({
        chat_id: payload.chatId,
        text,
        parse_mode: 'HTML',
        reply_markup: inlineKeyboard(buttons),
      });
      if (payload.hitId) {
        await env.DB.prepare('UPDATE oob_hits SET alerted = 1 WHERE id = ?').bind(payload.hitId).run();
      }
    } catch (err) {
      log('warn', 'oob-canary-catcher direct fallback failed; hit left alerted=0 for outbox sweep', {
        tokenId: payload.tokenId,
        error: String(err),
      });
    }
  }
}

/** Outbox recovery job: re-enqueues unalerted Workers hits (`alerted = 0`, non-bridged chats). */
export async function sweepUnalertedHits(c: BotContext): Promise<void> {
  const { results } = await c.env.DB
    .prepare(
      'SELECT h.id, h.token_id, h.chat_id, h.method, h.path, h.ip_hash, h.user_agent, t.kind, t.label, t.scope_target ' +
      'FROM oob_hits h JOIN oob_tokens t ON t.token_id = h.token_id ' +
      'WHERE h.alerted = 0 AND h.chat_id > 0 AND t.pull_key_hash IS NULL ' +
      'ORDER BY h.created_at ASC LIMIT 20',
    )
    .all<{
      id: number;
      token_id: string;
      chat_id: number;
      method: string;
      path: string;
      ip_hash: string;
      user_agent: string;
      kind: string;
      label: string;
      scope_target: string;
    }>();

  for (const row of results) {
    await c.enqueue('oob_alert', {
      chatId: row.chat_id,
      hitId: row.id,
      tokenId: row.token_id,
      kind: row.kind,
      label: row.label,
      scopeTarget: row.scope_target,
      method: row.method,
      path: row.path,
      ipHash: row.ip_hash,
      userAgent: row.user_agent,
      attempt: 1,
    } satisfies OobAlertPayload);
  }
}

async function atomicMintToken(
  db: D1Database,
  row: {
    tokenId: string;
    chatId: number;
    kind: CanaryKind;
    label: string;
    target: string;
    matchedScope: string;
    decoyValue: string;
    now: number;
    expiresAt: number;
    auditAction: string;
    auditDetail: string;
  },
): Promise<boolean> {
  const tokStmt = db
    .prepare(
      'INSERT INTO oob_tokens (token_id, chat_id, kind, label, scope_target, decoy_value, active, hit_count, created_at, expires_at) ' +
      'SELECT ?, ?, ?, ?, ?, ?, 1, 0, ?, ? ' +
      'WHERE EXISTS (SELECT 1 FROM oob_scopes WHERE chat_id = ? AND target = ?)',
    )
    .bind(
      row.tokenId, row.chatId, row.kind, row.label, row.target, row.decoyValue, row.now, row.expiresAt,
      row.chatId, row.matchedScope,
    );

  const logStmt = db
    .prepare(
      'INSERT INTO oob_audit_log (actor_id, action, target, detail, created_at) ' +
      'SELECT ?, ?, ?, ?, ? ' +
      'WHERE EXISTS (SELECT 1 FROM oob_tokens WHERE token_id = ? AND chat_id = ?)',
    )
    .bind(row.chatId, row.auditAction, row.target.slice(0, 120), row.auditDetail.slice(0, 240), row.now, row.tokenId, row.chatId);

  if (typeof db.batch === 'function') {
    const [tokRes] = await db.batch([tokStmt, logStmt]);
    return Number(tokRes?.meta?.changes ?? 0) > 0;
  }

  const scopesNow = await listScopes(db, row.chatId);
  if (!findMatchingScope(row.target, scopesNow)) return false;
  const tokRes = await tokStmt.run();
  if (!tokRes.meta?.changes) return false;
  try {
    await logStmt.run();
  } catch (err) {
    await db.prepare('DELETE FROM oob_tokens WHERE token_id = ?').bind(row.tokenId).run();
    throw err;
  }
  return true;
}

/**
 * Passive HTTP OOB interaction catcher mounted at `/m/oob-canary-catcher/c/:tokenId`.
 * Fail-closed: rejects malformed, unknown, inactive, expired, or out-of-scope tokens.
 * Also serves as the public unauthenticated callback route for paired Telegram Serverless tokens.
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

  const initialToken = await env.DB
    .prepare('SELECT chat_id, active, expires_at FROM oob_tokens WHERE token_id = ?')
    .bind(tokenId)
    .first<{ chat_id: number; active: number; expires_at: number }>();

  const preNow = nowSec();
  if (!initialToken || initialToken.active !== 1 || initialToken.expires_at < preNow) {
    return problem(404, 'Not found');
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

  // Idempotent dedup key: explicit X-Request-Id / CF-Ray header, or deterministic 15s request fingerprint.
  const explicitReqId = (req.headers.get('x-request-id') ?? req.headers.get('cf-ray') ?? '').trim();
  const dedupKey = explicitReqId
    ? `hdr:${explicitReqId.slice(0, 56)}`
    : `fp:${hex(await hmacSha256(hmacKey, `${tokenId}:${req.method}:${path}:${ipHash}:${userAgent}:${bodyPreview}:${Math.floor(preNow / DEDUP_WINDOW_SEC)}`)).slice(0, 24)}`;

  const outcome = await withOwnerMutex(initialToken.chat_id, async () => {
    const now = nowSec();
    const token = await env.DB
      .prepare(
        'SELECT token_id, chat_id, kind, label, scope_target, decoy_value, active, hit_count, created_at, expires_at, pull_key_hash ' +
        'FROM oob_tokens WHERE token_id = ?',
      )
      .bind(tokenId)
      .first<OobTokenRow>();

    if (!token || token.active !== 1 || token.expires_at < now) {
      return { status: 404 as const };
    }

    const scopes = await listScopes(env.DB, token.chat_id);
    const matchedScope = findMatchingScope(token.scope_target, scopes);
    if (!matchedScope) {
      log('warn', 'oob-canary-catcher callback refused (out of scope)', { tokenId, target: token.scope_target });
      return { status: 403 as const };
    }

    const existing = await env.DB
      .prepare('SELECT id, alerted FROM oob_hits WHERE token_id = ? AND dedup_key = ?')
      .bind(tokenId, dedupKey)
      .first<{ id: number; alerted: number }>();
    if (existing) {
      const isBridged = Boolean(token.pull_key_hash);
      return {
        status: 200 as const,
        now,
        shouldAlert: !isBridged && existing.alerted === 0,
        payload: {
          chatId: token.chat_id,
          hitId: existing.id,
          tokenId,
          kind: token.kind,
          label: token.label,
          scopeTarget: token.scope_target,
          method: req.method,
          path,
          ipHash,
          userAgent,
        } satisfies OobAlertPayload,
      };
    }

    if (token.hit_count >= MAX_HITS_PER_TOKEN) {
      return { status: 429 as const };
    }

    const incStmt = env.DB
      .prepare(
        'UPDATE oob_tokens SET hit_count = hit_count + 1 ' +
        'WHERE token_id = ? AND chat_id = ? AND active = 1 AND expires_at >= ? AND hit_count < ? ' +
        'AND EXISTS (SELECT 1 FROM oob_scopes WHERE chat_id = ? AND target = ?)',
      )
      .bind(tokenId, token.chat_id, now, MAX_HITS_PER_TOKEN, token.chat_id, matchedScope);

    const insertStmt = env.DB
      .prepare(
        'INSERT INTO oob_hits (token_id, chat_id, method, path, ip_hash, user_agent, headers_json, body_preview, created_at, dedup_key, alerted) ' +
        'SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0 ' +
        'WHERE EXISTS (SELECT 1 FROM oob_tokens WHERE token_id = ? AND chat_id = ? AND active = 1 AND expires_at >= ? AND hit_count <= ?) ' +
        'AND EXISTS (SELECT 1 FROM oob_scopes WHERE chat_id = ? AND target = ?)',
      )
      .bind(
        tokenId, token.chat_id, req.method, path, ipHash, userAgent, headersJson, bodyPreview, now, dedupKey,
        tokenId, token.chat_id, now, MAX_HITS_PER_TOKEN, token.chat_id, matchedScope,
      );

    const logStmt = env.DB
      .prepare(
        'INSERT INTO oob_audit_log (actor_id, action, target, detail, created_at) ' +
        'SELECT ?, ?, ?, ?, ? ' +
        'WHERE EXISTS (SELECT 1 FROM oob_tokens WHERE token_id = ? AND chat_id = ? AND active = 1 AND expires_at >= ?) ' +
        'AND EXISTS (SELECT 1 FROM oob_scopes WHERE chat_id = ? AND target = ?)',
      )
      .bind(
        token.chat_id, 'oob_hit', token.scope_target.slice(0, 120),
        `token=${tokenId} method=${req.method} ip=${ipHash}`.slice(0, 240), now,
        tokenId, token.chat_id, now, token.chat_id, matchedScope,
      );

    let hitId = 0;
    if (typeof env.DB.batch === 'function') {
      const [incRes, insertRes] = await env.DB.batch([incStmt, insertStmt, logStmt]);
      if (!incRes?.meta?.changes || !insertRes?.meta?.changes) {
        return { status: 429 as const };
      }
      hitId = Number(insertRes?.meta?.last_row_id ?? 0);
    } else {
      const incRes = await incStmt.run();
      if (!incRes.meta?.changes) return { status: 429 as const };
      let insertRes: D1Result;
      try {
        insertRes = await insertStmt.run();
        await logStmt.run();
      } catch (err) {
        await env.DB.prepare('UPDATE oob_tokens SET hit_count = MAX(0, hit_count - 1) WHERE token_id = ?').bind(tokenId).run();
        throw err;
      }
      hitId = Number(insertRes.meta?.last_row_id ?? 0);
    }

    const isBridged = Boolean(token.pull_key_hash);
    return {
      status: 200 as const,
      now,
      shouldAlert: !isBridged,
      payload: {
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
      } satisfies OobAlertPayload,
    };
  });

  if (outcome.status === 404) return problem(404, 'Not found');
  if (outcome.status === 403) return problem(403, 'Target out of scope');
  if (outcome.status === 429) return problem(429, 'Token hit quota reached or token inactive');

  if (outcome.shouldAlert) {
    await dispatchAlert(env, outcome.payload, outcome.now);
  }

  return json({ ok: true, id: tokenId.slice(0, 6) });
}

/**
 * Registers or revokes a paired Telegram Serverless token on this public Worker catcher route
 * so external unauthenticated target callbacks (`/m/oob-canary-catcher/c/:tokenId`) are captured
 * and pulled by Telegram Serverless.
 */
export async function handleBridgeRegister(req: Request, env: Env): Promise<Response> {
  const body = await readJson<{
    tokenId?: string;
    ownerId?: number;
    kind?: string;
    label?: string;
    scopeTarget?: string;
    matchedScope?: string;
    pullKeyHash?: string;
    active?: number;
    expiresAt?: number;
  }>(req, 8_192);

  const tokenId = String(body.tokenId ?? '').trim().toLowerCase();
  const pullKeyHash = String(body.pullKeyHash ?? '').trim().toLowerCase();
  if (!isValidTokenId(tokenId) || !/^[0-9a-f]{64}$/.test(pullKeyHash)) {
    return problem(400, 'Invalid bridge token parameters');
  }

  const existing = await env.DB
    .prepare('SELECT pull_key_hash, chat_id FROM oob_tokens WHERE token_id = ?')
    .bind(tokenId)
    .first<{ pull_key_hash: string | null; chat_id: number }>();

  if (existing) {
    if (!existing.pull_key_hash || !safeEqual(existing.pull_key_hash, pullKeyHash)) {
      return problem(403, 'Invalid pull key');
    }
    if (body.active === 0) {
      await env.DB.prepare('UPDATE oob_tokens SET active = 0 WHERE token_id = ?').bind(tokenId).run();
    }
    return json({ ok: true });
  }

  const normTarget = normalizeScopeEntry(String(body.scopeTarget ?? ''));
  const normScope = normalizeScopeEntry(String(body.matchedScope ?? body.scopeTarget ?? ''));
  if (!findMatchingScope(normTarget.target, [normScope.target])) {
    return problem(400, 'Target outside matched scope');
  }

  const ownerSlot = BRIDGE_CHAT_NAMESPACE - Math.abs(Number(body.ownerId ?? 1) % 100_000_000);
  const now = nowSec();
  const expiresAt = Math.min(now + TOKEN_TTL_SEC, Math.max(now + 60, Number(body.expiresAt ?? now + TOKEN_TTL_SEC)));
  const kind = CANARY_KINDS.includes(body.kind as CanaryKind) ? (body.kind as CanaryKind) : 'oob_url';
  const label = String(body.label ?? 'tgcloud-canary').slice(0, 60);
  const url = callbackUrlFor(env, tokenId);

  const scopeStmt = env.DB
    .prepare('INSERT OR IGNORE INTO oob_scopes (chat_id, target, kind, created_at) VALUES (?, ?, ?, ?)')
    .bind(ownerSlot, normScope.target, normScope.kind, now);
  const tokStmt = env.DB
    .prepare(
      'INSERT INTO oob_tokens (token_id, chat_id, kind, label, scope_target, decoy_value, active, hit_count, created_at, expires_at, pull_key_hash) ' +
      'VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?, ?, ?)',
    )
    .bind(tokenId, ownerSlot, kind, label, normTarget.target, url, now, expiresAt, pullKeyHash);

  if (typeof env.DB.batch === 'function') {
    await env.DB.batch([scopeStmt, tokStmt]);
  } else {
    await scopeStmt.run();
    await tokStmt.run();
  }

  return json({ ok: true, callbackUrl: url });
}

/** Capability-authenticated pull endpoint allowing Telegram Serverless to drain its captured public callbacks. */
export async function handleBridgePull(req: Request, env: Env): Promise<Response> {
  const body = await readJson<{ tokenId?: string; pullKey?: string }>(req, 4_096);
  const tokenId = String(body.tokenId ?? '').trim().toLowerCase();
  const pullKey = String(body.pullKey ?? '').trim();
  if (!isValidTokenId(tokenId) || pullKey.length < 16) {
    return problem(400, 'Invalid pull request');
  }

  const tok = await env.DB
    .prepare('SELECT token_id, pull_key_hash FROM oob_tokens WHERE token_id = ?')
    .bind(tokenId)
    .first<{ token_id: string; pull_key_hash: string | null }>();
  if (!tok?.pull_key_hash) return problem(404, 'Not found');

  const computed = await sha256Hex(pullKey);
  if (!safeEqual(computed, tok.pull_key_hash)) {
    return problem(403, 'Forbidden');
  }

  const { results } = await env.DB
    .prepare(
      'SELECT id, method, path, ip_hash, user_agent, created_at FROM oob_hits ' +
      'WHERE token_id = ? AND alerted = 0 ORDER BY id ASC LIMIT 25',
    )
    .bind(tokenId)
    .all<{ id: number; method: string; path: string; ip_hash: string; user_agent: string; created_at: number }>();

  for (const row of results) {
    await env.DB.prepare('UPDATE oob_hits SET alerted = 1 WHERE id = ?').bind(row.id).run();
  }

  return json({ ok: true, hits: results });
}

export async function sendOobAlert(input: unknown, c: TaskContext): Promise<void> {
  const alert = (input ?? {}) as Partial<OobAlertPayload>;
  if (!alert.chatId || !alert.tokenId) return;

  if (alert.hitId && c.env?.DB) {
    const row = await c.env.DB
      .prepare('SELECT id, alerted FROM oob_hits WHERE id = ? AND chat_id = ?')
      .bind(alert.hitId, alert.chatId)
      .first<{ id: number; alerted?: number }>();
    if (!row || row.alerted === 1) return;
  }

  const { text, buttons } = formatAlertHtml(alert);
  const attempt = Number(alert.attempt ?? 1);

  try {
    await c.api.sendMessage({
      chat_id: alert.chatId,
      text,
      parse_mode: 'HTML',
      reply_markup: inlineKeyboard(buttons),
    });
    if (alert.hitId && c.env?.DB) {
      await c.env.DB.prepare('UPDATE oob_hits SET alerted = 1 WHERE id = ?').bind(alert.hitId).run();
    }
  } catch (err) {
    if (err instanceof TelegramError && err.retryAfter) {
      await c.enqueue('oob_alert', { ...alert, attempt }, { delay: err.retryAfter });
      return;
    }
    if (attempt < MAX_ALERT_ATTEMPTS) {
      await c.enqueue('oob_alert', { ...alert, attempt: attempt + 1 }, { delay: attempt * 5 });
      return;
    }
    log('error', 'oob-canary-catcher alert delivery failed; leaving alerted=0 for outbox sweep', {
      chatId: alert.chatId,
      attempt,
      error: String(err),
    });
    throw err;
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
      const chatId = c.chatId;
      const userId = c.userId;
      const parts = cmd.args.trim().split(/\s+/).filter(Boolean);
      const action = (parts[0] ?? 'list').toLowerCase();

      if (action === 'list') {
        const scopes = await listScopes(c.env.DB, chatId);
        if (!scopes.length) return c.reply(c.t('scope_empty'));
        const lines = scopes.map((s) => `• <code>${escapeHtml(s)}</code>`);
        return c.reply(`${c.t('scope_list_title')}\n\n${lines.join('\n')}`);
      }

      if (action === 'add' && parts[1]) {
        const { target, kind } = normalizeScopeEntry(parts[1]);
        await withOwnerMutex(userId, async () => {
          await c.env.DB
            .prepare('INSERT OR IGNORE INTO oob_scopes (chat_id, target, kind, created_at) VALUES (?, ?, ?, ?)')
            .bind(chatId, target, kind, nowSec())
            .run();
          await recordAudit(c.env.DB, userId, 'scope_add', target, `kind=${kind}`);
        });
        return c.reply(c.t('scope_added', { target: escapeHtml(target), kind }));
      }

      if (action === 'del' && parts[1]) {
        const { target } = normalizeScopeEntry(parts[1]);
        await withOwnerMutex(userId, async () => {
          await c.env.DB
            .prepare('DELETE FROM oob_scopes WHERE chat_id = ? AND target = ?')
            .bind(chatId, target)
            .run();
          await recordAudit(c.env.DB, userId, 'scope_del', target, 'removed');
        });
        return c.reply(c.t('scope_deleted', { target: escapeHtml(target) }));
      }

      throw new UserError(c.t('scope_usage'));
    }));

    r.onCommand('mint', guarded(ownerOnly(), async (c, cmd) => {
      if (c.chatId == null || c.userId == null || c.chatId !== c.userId) {
        throw new UserError('Run sensitive OOB commands in a private chat with the bot.');
      }
      const chatId = c.chatId;
      const userId = c.userId;
      const parts = cmd.args.trim().split(/\s+/).filter(Boolean);
      const rawTarget = parts[0];
      if (!rawTarget) throw new UserError(c.t('mint_usage'));

      const { target } = normalizeScopeEntry(rawTarget);
      const label = parts.slice(1).join(' ').slice(0, 60) || 'oob-probe';
      const tokenId = randomTokenId(16);
      const url = callbackUrlFor(c.env, tokenId);

      await withOwnerMutex(userId, async () => {
        const scopes = await listScopes(c.env.DB, chatId);
        if (!scopes.length) {
          await recordAudit(c.env.DB, userId, 'mint_denied_empty_scope', rawTarget, 'empty scope');
          throw new UserError(c.t('scope_empty'));
        }
        const matchedScope = findMatchingScope(target, scopes);
        if (!matchedScope) {
          await recordAudit(c.env.DB, userId, 'mint_denied_scope', target, 'out of scope');
          throw new UserError(c.t('scope_denied', { target: escapeHtml(target) }));
        }
        const now = nowSec();
        const ok = await atomicMintToken(c.env.DB, {
          tokenId,
          chatId,
          kind: 'oob_url',
          label,
          target,
          matchedScope,
          decoyValue: url,
          now,
          expiresAt: now + TOKEN_TTL_SEC,
          auditAction: 'mint_oob',
          auditDetail: `token=${tokenId}`,
        });
        if (!ok) {
          await recordAudit(c.env.DB, userId, 'mint_denied_scope', target, 'scope removed concurrently');
          throw new UserError(c.t('scope_denied', { target: escapeHtml(target) }));
        }
      });

      return c.replyWithKeyboard(
        c.t('mint_ok', { tokenId, target: escapeHtml(target), url: escapeHtml(url) }),
        [[{ text: 'Revoke', data: `oob:revoke:${tokenId}` }]],
      );
    }));

    r.onCommand('canary', guarded(ownerOnly(), async (c, cmd) => {
      if (c.chatId == null || c.userId == null || c.chatId !== c.userId) {
        throw new UserError('Run sensitive OOB commands in a private chat with the bot.');
      }
      const chatId = c.chatId;
      const userId = c.userId;
      const parts = cmd.args.trim().split(/\s+/).filter(Boolean);
      const kind = (parts[0] ?? '').toLowerCase() as CanaryKind;
      const rawTarget = parts[1];
      if (!rawTarget || !CANARY_KINDS.includes(kind) || kind === 'oob_url') {
        throw new UserError(c.t('canary_usage'));
      }

      const { target } = normalizeScopeEntry(rawTarget);
      const label = parts.slice(2).join(' ').slice(0, 60) || `${kind}-decoy`;
      const tokenId = randomTokenId(16);
      const url = callbackUrlFor(c.env, tokenId);
      const decoy = buildDecoyPayload(kind, tokenId, url);

      await withOwnerMutex(userId, async () => {
        const scopes = await listScopes(c.env.DB, chatId);
        if (!scopes.length) {
          await recordAudit(c.env.DB, userId, 'canary_denied_empty_scope', rawTarget, `kind=${kind}`);
          throw new UserError(c.t('scope_empty'));
        }
        const matchedScope = findMatchingScope(target, scopes);
        if (!matchedScope) {
          await recordAudit(c.env.DB, userId, 'canary_denied_scope', target, `kind=${kind}`);
          throw new UserError(c.t('scope_denied', { target: escapeHtml(target) }));
        }
        const now = nowSec();
        const ok = await atomicMintToken(c.env.DB, {
          tokenId,
          chatId,
          kind,
          label,
          target,
          matchedScope,
          decoyValue: decoy,
          now,
          expiresAt: now + TOKEN_TTL_SEC,
          auditAction: 'mint_canary',
          auditDetail: `kind=${kind} token=${tokenId}`,
        });
        if (!ok) {
          await recordAudit(c.env.DB, userId, 'canary_denied_scope', target, 'scope removed concurrently');
          throw new UserError(c.t('scope_denied', { target: escapeHtml(target) }));
        }
      });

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
      if (c.chatId == null || c.userId == null || c.chatId !== c.userId) {
        throw new UserError('Run sensitive OOB commands in a private chat with the bot.');
      }
      const chatId = c.chatId;
      const userId = c.userId;
      const tokenId = cmd.args.trim().toLowerCase();
      if (!isValidTokenId(tokenId)) throw new UserError(c.t('revoke_usage'));

      const changed = await withOwnerMutex(userId, async () => {
        const res = await c.env.DB
          .prepare('UPDATE oob_tokens SET active = 0 WHERE token_id = ? AND chat_id = ?')
          .bind(tokenId, chatId)
          .run();
        await recordAudit(c.env.DB, userId, 'revoke_token', tokenId, 'manual');
        return Number(res.meta?.changes ?? 0);
      });

      if (!changed) return c.reply(c.t('revoke_missing', { tokenId }));
      return c.reply(c.t('revoke_ok', { tokenId }));
    }));

    r.onCommand('audit', guarded(ownerOnly(), async (c) => {
      if (c.chatId == null || c.userId == null || c.chatId !== c.userId) {
        throw new UserError('Run sensitive OOB commands in a private chat with the bot.');
      }
      const { results } = await c.env.DB
        .prepare('SELECT action, target, detail, created_at FROM oob_audit_log WHERE actor_id = ? ORDER BY created_at DESC LIMIT 10')
        .bind(c.userId)
        .all<{ action: string; target: string; detail: string; created_at: number }>();

      if (!results.length) return c.reply(c.t('audit_empty'));
      const lines = results.map(
        (a) => `• <b>${escapeHtml(a.action)}</b> <code>${escapeHtml(a.target)}</code> — ${escapeHtml(a.detail)}`,
      );
      return c.reply(`${c.t('audit_title')}\n\n${lines.join('\n')}`);
    }));

    r.onCallbackPrefix('oob:inspect:', async (c, { rest }) => {
      if (!isGlobalAdmin(c) || c.chatId == null || c.userId == null || c.chatId !== c.userId) {
        return c.answer(c.t('admins_only'), { show_alert: true });
      }
      const hitId = Number(rest);
      if (!Number.isInteger(hitId) || hitId <= 0) {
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
      if (!isGlobalAdmin(c) || c.chatId == null || c.userId == null || c.chatId !== c.userId) {
        return c.answer(c.t('admins_only'), { show_alert: true });
      }
      const chatId = c.chatId;
      const userId = c.userId;
      const tokenId = rest.trim().toLowerCase();
      if (!isValidTokenId(tokenId)) {
        return c.answer('Invalid token.', { show_alert: true });
      }
      await withOwnerMutex(userId, async () => {
        await c.env.DB
          .prepare('UPDATE oob_tokens SET active = 0 WHERE token_id = ? AND chat_id = ?')
          .bind(tokenId, chatId)
          .run();
        await recordAudit(c.env.DB, userId, 'revoke_token', tokenId, 'callback');
      });
      await c.answer('Revoked.');
      return c.reply(c.t('revoke_ok', { tokenId }));
    });
  },
  routes: [
    { method: 'GET', path: '/c/:tokenId', handler: handleOobCallback },
    { method: 'POST', path: '/c/:tokenId', handler: handleOobCallback },
    { method: 'POST', path: '/bridge/register', handler: handleBridgeRegister },
    { method: 'POST', path: '/bridge/pull', handler: handleBridgePull },
  ],
  schedules: {
    '0 */6 * * *': sweepUnalertedHits,
  },
  tasks: {
    oob_alert: sendOobAlert,
  },
  endpoints: {
    dashboard: dashboardEndpoint,
  },
  privacy: {
    tr: 'oob-canary-catcher yalnızca yetkili kapsam listesini, ürettiğiniz OOB/canary tokenlarını, yakalanan etkileşimlerin özet metadata/hash kayıtlarını ve denetim günlüğünü (7 gün) saklar. /forget tüm kayıtları siler.',
    en: 'oob-canary-catcher stores only your authorized scope list, minted OOB/canary tokens, minimized/hashed interaction metadata, and audit logs (7-day retention). /forget deletes all records.',
  },
  async forget(db, userId) {
    await withOwnerMutex(userId, async () => {
      const stmts = [
        db.prepare('DELETE FROM oob_hits WHERE chat_id = ?').bind(userId),
        db.prepare('DELETE FROM oob_tokens WHERE chat_id = ?').bind(userId),
        db.prepare('DELETE FROM oob_scopes WHERE chat_id = ?').bind(userId),
        db.prepare('DELETE FROM oob_audit_log WHERE actor_id = ?').bind(userId),
      ];
      if (typeof db.batch === 'function') {
        await db.batch(stmts);
      } else {
        for (const s of stmts) await s.run();
      }
    });
  },
  async cleanup(c: BotContext) {
    const now = nowSec();
    const cutoff = now - TOKEN_TTL_SEC;
    const h = await c.env.DB.prepare('DELETE FROM oob_hits WHERE created_at < ?').bind(cutoff).run();
    const t = await c.env.DB.prepare('DELETE FROM oob_tokens WHERE expires_at < ?').bind(now).run();
    const a = await c.env.DB.prepare('DELETE FROM oob_audit_log WHERE created_at < ?').bind(cutoff).run();
    const s = await c.env.DB.prepare('DELETE FROM oob_scopes WHERE created_at < ?').bind(cutoff).run();
    return {
      deletedHits: Number(h.meta?.changes ?? 0),
      deletedTokens: Number(t.meta?.changes ?? 0),
      deletedAudits: Number(a.meta?.changes ?? 0),
      deletedScopes: Number(s.meta?.changes ?? 0),
    };
  },
});

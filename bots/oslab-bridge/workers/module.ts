import {
  adminOnly, defineEndpoint, defineModule, envOf, escapeHtml, guarded, json, log, nowSec, problem,
  TelegramError, UserError,
  type BotContext, type EndpointContext, type Env, type TaskContext,
} from '@workers-lab/engine';
import { en, tr } from './locales';
import {
  isInScope, parseAllowedScope, validateTelemetryPayload, verifyTelemetryHmac,
  type TriageStatus,
} from './security';

export interface OslabEnv extends Env {
  ALLOWED_SCOPE?: string;
  TELEMETRY_HMAC_SECRET?: string;
}

export interface RunRow {
  run_id: string;
  vm_id: string;
  platform: string;
  event_type: string;
  status: string;
  app_name: string | null;
  artifact_sha256: string | null;
  security_score: number | null;
  high_count: number;
  medium_count: number;
  low_count: number;
  summary: string | null;
  triage_status: TriageStatus;
  triaged_by: number | null;
  triaged_at: number | null;
  created_at: number;
}

export const LATEST_CACHE_KEY = 'oslab:latest';
export const NONCE_PREFIX = 'oslab:nonce:';
const NONCE_TTL_SEC = 600;
const LATEST_TTL_SEC = 3600;
const RETENTION_SEC = 14 * 86_400;
const INGEST_RATE_LIMIT_PER_MIN = 30;
const MAX_BODY_BYTES = 16_384;

export function parseAdminIds(raw?: string): number[] {
  if (!raw || !raw.trim()) return [];
  return [...new Set(
    raw
      .split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isSafeInteger(n) && n !== 0),
  )];
}

/** KV allows 1,000 writes/day on the free plan: catch refused writes so telemetry ingest never crashes. */
async function tryKvPut(cache: KVNamespace, key: string, value: string, ttlSec: number): Promise<boolean> {
  try {
    await cache.put(key, value, { expirationTtl: ttlSec });
    return true;
  } catch (e) {
    log('warn', 'oslab-bridge kv write failed', { key, error: String(e) });
    return false;
  }
}

async function tryKvDelete(cache: KVNamespace, key: string): Promise<void> {
  try {
    await cache.delete(key);
  } catch (e) {
    log('warn', 'oslab-bridge kv delete failed', { key, error: String(e) });
  }
}

async function writeAudit(
  db: D1Database,
  actor: string,
  action: string,
  target: string,
  outcome: string,
  detail?: string,
): Promise<void> {
  await db
    .prepare(
      'INSERT INTO oslab_audit_log (actor, action, target, outcome, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    )
    .bind(actor, action, target, outcome, detail ?? null, nowSec())
    .run();
}

async function refreshLatestCache(db: D1Database, cache: KVNamespace): Promise<void> {
  const { results } = await db
    .prepare(
      'SELECT run_id, vm_id, platform, event_type, status, app_name, security_score, high_count, medium_count, low_count, triage_status, created_at ' +
      'FROM oslab_runs ORDER BY created_at DESC LIMIT 10',
    )
    .all<RunRow>();
  if (results.length === 0) {
    await tryKvDelete(cache, LATEST_CACHE_KEY);
    return;
  }
  await tryKvPut(cache, LATEST_CACHE_KEY, JSON.stringify(results), LATEST_TTL_SEC);
}

export function formatRunHtml(run: RunRow): string {
  const badge = run.triage_status === 'critical'
    ? '[KRİTİK]'
    : run.triage_status === 'reviewed'
      ? '[İNCELENDİ]'
      : '[YENİ]';
  const lines = [
    `${badge} <b>${escapeHtml(run.run_id)}</b>`,
    `VM: <code>${escapeHtml(run.vm_id)}</code> (${escapeHtml(run.platform)})`,
    `Olay: <code>${escapeHtml(run.event_type)}</code> — Durum: <b>${escapeHtml(run.status)}</b>`,
  ];
  if (run.app_name) lines.push(`Uygulama: <code>${escapeHtml(run.app_name)}</code>`);
  if (run.artifact_sha256) lines.push(`SHA-256: <code>${escapeHtml(run.artifact_sha256.slice(0, 16))}…</code>`);
  if (run.security_score !== null && run.security_score !== undefined) {
    lines.push(`MobSF Skor: <b>${run.security_score}/100</b> | Yüksek: ${run.high_count} • Orta: ${run.medium_count} • Düşük: ${run.low_count}`);
  } else if (run.high_count || run.medium_count || run.low_count) {
    lines.push(`Bulgular — Yüksek: ${run.high_count} • Orta: ${run.medium_count} • Düşük: ${run.low_count}`);
  }
  if (run.summary) lines.push(`Özet: ${escapeHtml(run.summary)}`);
  return lines.join('\n');
}

export function triageKeyboard(runId: string) {
  return [[
    { text: 'İncelendi', data: `triage:ack:${runId}` },
    { text: 'Kritik İşaretle', data: `triage:crit:${runId}` },
    { text: 'Sil', data: `triage:del:${runId}` },
  ]];
}

/**
 * POST /m/oslab-bridge/ingest
 * Fail-closed scope check -> HMAC-SHA256 verification -> payload validation -> target scope check
 * -> KV replay check -> D1 rate limit -> D1 persistence + audit log -> Queue notification.
 */
export async function handleIngest(req: Request, rawEnv: Env): Promise<Response> {
  const env = rawEnv as OslabEnv;
  const scope = parseAllowedScope(env.ALLOWED_SCOPE);

  // 1. Scope-first (Fail-Closed): empty ALLOWED_SCOPE immediately refuses everything.
  if (scope.length === 0) {
    return problem(403, 'ALLOWED_SCOPE is not configured (fail-closed).');
  }

  // 2. Read body with size bound and verify HMAC-SHA256 + timestamp + nonce.
  const rawBody = await req.text();
  if (rawBody.length > MAX_BODY_BYTES) {
    return problem(413, 'Telemetry payload exceeds maximum size (16 KB).');
  }
  const timestamp = req.headers.get('X-Oslab-Timestamp');
  const nonce = req.headers.get('X-Oslab-Nonce');
  const signature = req.headers.get('X-Oslab-Signature');

  const auth = await verifyTelemetryHmac(env.TELEMETRY_HMAC_SECRET, timestamp, nonce, rawBody, signature);
  if (!auth.ok) {
    return problem(401, auth.reason);
  }

  // 3. Parse and strictly validate passive telemetry JSON.
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return problem(400, 'Malformed JSON payload.');
  }
  let payload;
  try {
    payload = validateTelemetryPayload(parsed);
  } catch (err) {
    return problem(400, err instanceof Error ? err.message : 'Invalid telemetry payload.');
  }

  // 4. Verify incoming vm_id / target is explicitly inside ALLOWED_SCOPE.
  if (!isInScope(scope, payload.vm_id, payload.target)) {
    await writeAudit(
      env.DB,
      `vm:${payload.vm_id}`,
      'ingest',
      payload.target ?? payload.vm_id,
      'denied_scope',
      `run_id=${payload.run_id}`,
    );
    return problem(403, `VM or target "${payload.vm_id}" is outside ALLOWED_SCOPE.`);
  }

  // 5. KV replay protection (checked after HMAC + scope so unauthenticated traffic never touches KV).
  const nonceKey = `${NONCE_PREFIX}${nonce}`;
  if (await env.CACHE.get(nonceKey)) {
    await writeAudit(env.DB, `vm:${payload.vm_id}`, 'ingest', payload.vm_id, 'denied_replay', `nonce=${nonce}`);
    return problem(409, 'Replayed telemetry nonce rejected.');
  }

  // 6. Per-VM rate limit using D1 audit log (avoids per-request KV counter writes).
  const windowStart = nowSec() - 60;
  const recent = await env.DB
    .prepare('SELECT COUNT(*) AS cnt FROM oslab_audit_log WHERE actor = ? AND action = ? AND created_at >= ?')
    .bind(`vm:${payload.vm_id}`, 'ingest', windowStart)
    .first<{ cnt: number }>();
  if ((recent?.cnt ?? 0) >= INGEST_RATE_LIMIT_PER_MIN) {
    return problem(429, 'Telemetry ingest rate limit exceeded for this VM.');
  }

  // 7. Persist run & audit log in D1, mark nonce + latest cache in KV, enqueue Telegram alert.
  const ts = nowSec();
  await env.DB
    .prepare(
      'INSERT INTO oslab_runs ' +
      '(run_id, vm_id, platform, event_type, status, app_name, artifact_sha256, security_score, high_count, medium_count, low_count, summary, triage_status, created_at) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ' +
      'ON CONFLICT(run_id) DO UPDATE SET ' +
      'status = excluded.status, security_score = excluded.security_score, ' +
      'high_count = excluded.high_count, medium_count = excluded.medium_count, ' +
      'low_count = excluded.low_count, summary = excluded.summary',
    )
    .bind(
      payload.run_id,
      payload.vm_id,
      payload.platform,
      payload.event_type,
      payload.status,
      payload.app_name ?? null,
      payload.artifact_sha256 ?? null,
      payload.security_score ?? null,
      payload.high_count,
      payload.medium_count,
      payload.low_count,
      payload.summary ?? null,
      'new',
      ts,
    )
    .run();

  await writeAudit(env.DB, `vm:${payload.vm_id}`, 'ingest', payload.target ?? payload.vm_id, 'accepted', `run_id=${payload.run_id}`);
  await tryKvPut(env.CACHE, nonceKey, '1', NONCE_TTL_SEC);
  await refreshLatestCache(env.DB, env.CACHE);
  await env.TASKS.send({ name: 'notify_run', input: { runId: payload.run_id }, enqueuedAt: ts });

  return json({ ok: true, run_id: payload.run_id, vm_id: payload.vm_id, status: payload.status }, { status: 202 });
}

/** Queue task: sends the sanitized telemetry alert with triage buttons to all ADMIN_CHAT_IDS. */
export async function notifyRun(input: unknown, c: TaskContext): Promise<void> {
  const { runId } = (input ?? {}) as { runId?: string };
  if (!runId) return;
  const run = await c.env.DB.prepare('SELECT * FROM oslab_runs WHERE run_id = ?').bind(runId).first<RunRow>();
  if (!run) return;

  const admins = parseAdminIds(c.env.ADMIN_CHAT_IDS);
  if (admins.length === 0) return;

  const text = formatRunHtml(run);
  const inline_keyboard = triageKeyboard(run.run_id).map((row) =>
    row.map((b) => ({ text: b.text, callback_data: b.data })),
  );

  for (const chatId of admins) {
    try {
      await c.api.sendMessage({
        chat_id: chatId,
        text,
        parse_mode: 'HTML',
        reply_markup: { inline_keyboard },
      });
    } catch (err) {
      if (err instanceof TelegramError && err.retryAfter) {
        log('warn', 'oslab-bridge telegram flood control', { chatId, retryAfter: err.retryAfter });
        return;
      }
      log('warn', 'oslab-bridge notify failed', { chatId, error: String(err) });
    }
  }
}

/** Permanently deletes all telemetry runs, audit logs, and KV cache keys (used by /forget). */
export async function purgeTelemetryData(db: D1Database, cache: KVNamespace | undefined, userId: number): Promise<void> {
  await db.prepare('DELETE FROM oslab_runs').run();
  await db.prepare('DELETE FROM oslab_audit_log').run();
  if (cache) await tryKvDelete(cache, LATEST_CACHE_KEY);
  log('info', 'oslab-bridge telemetry purged via forget', { userId });
}

/** Mini App / browser endpoint: returns recent runs and scope status for admin users only. */
const runsEndpoint = defineEndpoint('runs', async (input: { highOnly?: boolean }, c: EndpointContext) => {
  const env = envOf<OslabEnv>(c);
  const admins = parseAdminIds(env.ADMIN_CHAT_IDS);
  if (!admins.includes(c.user.id)) {
    throw new UserError('Admin access required.');
  }
  const scope = parseAllowedScope(env.ALLOWED_SCOPE);
  const sql = input?.highOnly
    ? 'SELECT * FROM oslab_runs WHERE high_count > 0 OR security_score < 50 OR triage_status = ? ORDER BY created_at DESC LIMIT 20'
    : 'SELECT * FROM oslab_runs ORDER BY created_at DESC LIMIT 20';
  const stmt = input?.highOnly ? c.env.DB.prepare(sql).bind('critical') : c.env.DB.prepare(sql);
  const { results } = await stmt.all<RunRow>();
  return { scope, runs: results };
});

export default defineModule({
  name: 'oslab-bridge',
  commands: [
    { command: 'runs', description: { tr: 'Son os-lab VM ve MobSF koşularını listele', en: 'List latest os-lab VM & MobSF runs' }, admin: true },
    { command: 'run', description: { tr: 'Belirli bir koşuyu incele: /run <id>', en: 'Inspect a run: /run <id>' }, admin: true },
    { command: 'scope', description: { tr: 'Yetkili ALLOWED_SCOPE listesini göster', en: 'Show authorized ALLOWED_SCOPE list' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('runs', guarded(adminOnly(), async (c) => {
      const { results } = await c.env.DB
        .prepare('SELECT * FROM oslab_runs ORDER BY created_at DESC LIMIT 10')
        .all<RunRow>();
      if (!results.length) return c.reply(c.t('runs_empty'));
      const lines = results.map((row) =>
        `• <b>${escapeHtml(row.run_id)}</b> [${escapeHtml(row.triage_status)}] — ` +
        `<code>${escapeHtml(row.vm_id)}</code> (${escapeHtml(row.event_type)}/${escapeHtml(row.status)}, H:${row.high_count})`,
      );
      const kb = results.slice(0, 5).map((row) => [
        { text: `İncele: ${row.run_id}`, data: `triage:view:${row.run_id}` },
      ]);
      return c.replyWithKeyboard(`${c.t('runs_title')}\n\n${lines.join('\n')}`, kb);
    }));

    r.onCommand('run', guarded(adminOnly(), async (c, cmd) => {
      const runId = cmd.args.trim();
      if (!runId) return c.reply(c.t('run_usage'));
      const run = await c.env.DB.prepare('SELECT * FROM oslab_runs WHERE run_id = ?').bind(runId).first<RunRow>();
      if (!run) return c.reply(c.t('run_not_found'));
      return c.replyWithKeyboard(formatRunHtml(run), triageKeyboard(run.run_id));
    }));

    r.onCommand('scope', guarded(adminOnly(), async (c) => {
      const env = envOf<OslabEnv>(c);
      const scope = parseAllowedScope(env.ALLOWED_SCOPE);
      if (scope.length === 0) return c.reply(c.t('scope_empty'));
      const items = scope.map((s) => `• <code>${escapeHtml(s)}</code>`).join('\n');
      return c.reply(`${c.t('scope_title')}\n\n${items}\n\n${c.t('scope_footer')}`);
    }));

    r.onCallbackPrefix('triage:', async (c, { rest }) => {
      if (!c.userId || !parseAdminIds(c.env.ADMIN_CHAT_IDS).includes(c.userId)) {
        return c.answer(c.t('triage_admin_only'), { show_alert: true });
      }
      const sep = rest.indexOf(':');
      if (sep === -1) return c.answer('Geçersiz işlem.', { show_alert: true });
      const action = rest.slice(0, sep);
      const runId = rest.slice(sep + 1).trim();
      if (!runId) return c.answer('Geçersiz koşu kimliği.', { show_alert: true });

      const run = await c.env.DB.prepare('SELECT * FROM oslab_runs WHERE run_id = ?').bind(runId).first<RunRow>();
      if (!run) return c.answer(c.t('run_not_found'), { show_alert: true });

      if (action === 'view') {
        await c.answer();
        return c.replyWithKeyboard(formatRunHtml(run), triageKeyboard(run.run_id));
      }

      if (action === 'ack' || action === 'crit') {
        const nextStatus: TriageStatus = action === 'ack' ? 'reviewed' : 'critical';
        await c.env.DB
          .prepare('UPDATE oslab_runs SET triage_status = ?, triaged_by = ?, triaged_at = ? WHERE run_id = ?')
          .bind(nextStatus, c.userId ?? 0, nowSec(), runId)
          .run();
        await writeAudit(c.env.DB, `user:${c.userId ?? 0}`, `triage_${nextStatus}`, run.vm_id, 'ok', `run_id=${runId}`);
        await refreshLatestCache(c.env.DB, c.env.CACHE);
        await c.answer(c.t(action === 'ack' ? 'triage_ack_done' : 'triage_crit_done'));
        const updated: RunRow = { ...run, triage_status: nextStatus };
        return c.edit(formatRunHtml(updated), { rows: triageKeyboard(runId) });
      }

      if (action === 'del') {
        await c.env.DB.prepare('DELETE FROM oslab_runs WHERE run_id = ?').bind(runId).run();
        await writeAudit(c.env.DB, `user:${c.userId ?? 0}`, 'triage_delete', run.vm_id, 'ok', `run_id=${runId}`);
        await refreshLatestCache(c.env.DB, c.env.CACHE);
        await c.answer(c.t('triage_del_done'), { show_alert: true });
        return c.edit(`🗑 <b>${escapeHtml(runId)}</b> kalıcı olarak silindi.`);
      }

      return c.answer('Bilinmeyen triyaj eylemi.', { show_alert: true });
    });
  },
  routes: [
    { method: 'POST', path: '/ingest', handler: handleIngest },
  ],
  tasks: {
    notify_run: notifyRun,
  },
  endpoints: {
    runs: runsEndpoint,
  },
  privacy: {
    tr: 'oslab-bridge yalnızca yetkili os-lab VM koşu özetlerini, MobSF statik analiz skorlarını ve denetim kayıtlarını 14 gün boyunca saklar; ham ikili dosya veya kişisel veri tutulmaz. /forget komutu tüm kayıtları siler.',
    en: 'oslab-bridge stores only authorized os-lab VM run summaries, MobSF static analysis scores, and audit logs for 14 days; no raw binaries or PII are stored. /forget permanently deletes all records.',
  },
  async forget(db, userId) {
    await purgeTelemetryData(db, undefined, userId);
  },
  async cleanup(c: BotContext) {
    const cutoff = nowSec() - RETENTION_SEC;
    const runs = await c.env.DB.prepare('DELETE FROM oslab_runs WHERE created_at < ?').bind(cutoff).run();
    const audits = await c.env.DB.prepare('DELETE FROM oslab_audit_log WHERE created_at < ?').bind(cutoff).run();
    await refreshLatestCache(c.env.DB, c.env.CACHE);
    return {
      runsDeleted: runs.meta?.changes ?? 0,
      auditsDeleted: audits.meta?.changes ?? 0,
    };
  },
});

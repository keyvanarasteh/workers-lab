import {
  defineEndpoint, defineModule, envOf, escapeHtml, guarded, hex, hmacSha256, HttpError, isGlobalAdmin,
  json, list, log, nowSec, ownerOnly, safeEqual, TelegramError, UserError,
  type BotContext, type EndpointContext, type Env, type TaskContext,
} from '@workers-lab/engine';
import {
  analyzePassiveSurface, buildFindingReportMarkdown, fetchPassiveHeaders, isTargetInScope,
  normalizeScopeEntry, parsePublicInspectUrl, parseRawHeaders,
  type SurfaceReport,
} from './analyzer';
import { en, tr } from './locales';

const REPORT_CACHE_PREFIX = 'sl:report:';
const REPORT_TTL_SEC = 6 * 3600;
const RETENTION_SEC = 30 * 86_400;
const MAX_CRON_TARGETS = 4;

interface ScopeRow {
  entry: string;
  kind: 'domain' | 'wildcard' | 'lab';
  added_by: number;
  last_score: number | null;
  created_at: number;
  updated_at: number;
}

interface FindingRow {
  id: number;
  target: string;
  actor_id: number;
  code: string;
  severity: string;
  title: string;
  detail: string;
  remediation: string;
  status: string;
  created_at: number;
  updated_at: number;
}

interface IngestEnv {
  INGEST_HMAC_SECRET?: string;
}

async function tryKvPut(cache: KVNamespace, key: string, value: string, ttl: number): Promise<boolean> {
  try {
    await cache.put(key, value, { expirationTtl: ttl });
    return true;
  } catch (err) {
    log('warn', 'surface-lens kv put failed', { key, error: String(err) });
    return false;
  }
}

async function recordAuditLog(
  db: D1Database,
  actorId: number,
  action: string,
  target: string,
  decision: 'ALLOW' | 'DENY',
  detail: string,
): Promise<void> {
  await db
    .prepare('INSERT INTO sl_audit_log (actor_id, action, target, decision, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .bind(actorId, action, target.slice(0, 120), decision, detail.slice(0, 240), nowSec())
    .run();
}

async function listScopeEntries(db: D1Database): Promise<ScopeRow[]> {
  const { results } = await db
    .prepare('SELECT entry, kind, added_by, last_score, created_at, updated_at FROM sl_scope ORDER BY entry ASC LIMIT 50')
    .all<ScopeRow>();
  return results;
}

/** Fail-closed scope gate (MYO062 Rule #1): empty scope or out-of-scope target ALWAYS throws and logs DENY. */
export async function assertInScope(
  db: D1Database,
  actorId: number,
  action: string,
  targetHost: string,
): Promise<void> {
  const rows = await listScopeEntries(db);
  if (rows.length === 0) {
    await recordAuditLog(db, actorId, action, targetHost, 'DENY', 'Scope allow-list is empty (fail-closed)');
    throw new UserError('Refused (fail-closed): engagement scope allow-list is empty. Add an authorized target with /scope add first.');
  }
  const entries = rows.map((r) => r.entry);
  if (!isTargetInScope(targetHost, entries)) {
    await recordAuditLog(db, actorId, action, targetHost, 'DENY', 'Target outside authorized engagement scope');
    throw new UserError(`Refused (out-of-scope): "${targetHost}" is not in the authorized engagement scope.`);
  }
}

async function persistAnalysis(
  db: D1Database,
  actorId: number,
  target: string,
  source: 'passive_get' | 'os_lab_ingest',
  report: SurfaceReport,
): Promise<number[]> {
  const now = nowSec();
  await db
    .prepare('INSERT INTO sl_snapshots (target, source, actor_id, score, grade, headers_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .bind(target, source, actorId, report.score, report.grade, JSON.stringify(report.redactedHeaders), now)
    .run();

  const ids: number[] = [];
  for (const f of report.findings) {
    const r = await db
      .prepare(
        'INSERT INTO sl_findings (target, actor_id, code, severity, title, detail, remediation, status, created_at, updated_at) ' +
        'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      )
      .bind(target, actorId, f.code, f.severity, f.title, f.detail, f.remediation, 'open', now, now)
      .run();
    if (r.meta?.last_row_id) ids.push(Number(r.meta.last_row_id));
  }

  await db
    .prepare('UPDATE sl_scope SET last_score = ?, updated_at = ? WHERE entry = ?')
    .bind(report.score, now, target)
    .run();

  await recordAuditLog(db, actorId, source, target, 'ALLOW', `score=${report.score} grade=${report.grade} findings=${report.findings.length}`);
  return ids;
}

export async function runPassiveInspect(c: { env: Env }, actorId: number, rawUrl: string): Promise<{ report: SurfaceReport; findingIds: number[] }> {
  const { url, host } = parsePublicInspectUrl(rawUrl);
  await assertInScope(c.env.DB, actorId, 'inspect', host);
  const headers = await fetchPassiveHeaders(url);
  const report = analyzePassiveSurface(host, headers);
  const findingIds = await persistAnalysis(c.env.DB, actorId, host, 'passive_get', report);
  return { report, findingIds };
}

function formatReportHtml(report: SurfaceReport): string {
  const lines = [
    `<b>Surface Lens Passive Audit — ${escapeHtml(report.target)}</b>`,
    `Score: <b>${report.score}/100 (${report.grade})</b> · Findings: <b>${report.findings.length}</b>`,
    `Cookies inspected: ${report.cookieFlags.length} (values redacted)`,
    '',
  ];
  if (!report.findings.length) {
    lines.push('✅ No passive CSP, CORS, cookie, or header issues detected.');
  } else {
    for (const f of report.findings.slice(0, 6)) {
      lines.push(`• <b>[${f.severity}] ${escapeHtml(f.code)}</b> — ${escapeHtml(f.title)}`);
      lines.push(`  <i>${escapeHtml(f.detail)}</i>`);
    }
  }
  return lines.join('\n');
}

/** Cron (every 6h): passive single-GET drift check on enrolled public (non-lab) in-scope domains. */
export async function driftWatch(c: BotContext): Promise<void> {
  const { results } = await c.env.DB.prepare(
    "SELECT entry, kind, added_by, last_score, created_at, updated_at FROM sl_scope WHERE kind = 'domain' ORDER BY updated_at ASC LIMIT ?",
  )
    .bind(MAX_CRON_TARGETS)
    .all<ScopeRow>();

  for (const row of results) {
    try {
      const headers = await fetchPassiveHeaders(`https://${row.entry}/`);
      const report = analyzePassiveSurface(row.entry, headers);
      await persistAnalysis(c.env.DB, row.added_by, row.entry, 'passive_get', report);
      const regressed = row.last_score !== null && report.score < row.last_score;
      const severe = report.findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
      if (regressed || (row.last_score === null && severe)) {
        await c.enqueue('alert', {
          kind: 'drift',
          target: row.entry,
          previousScore: row.last_score,
          score: report.score,
          grade: report.grade,
          topFinding: report.findings[0]?.title ?? 'Passive posture regression',
        });
      }
    } catch (err) {
      log('warn', 'surface-lens cron drift check failed', { target: row.entry, error: String(err) });
    }
  }
}

export interface SurfaceAlertPayload {
  kind: 'drift' | 'ingest';
  target: string;
  score: number;
  grade: string;
  previousScore?: number | null;
  topFinding?: string;
  findingId?: number;
  cursor?: number;
}

/** Queue task (max_retries: 0): at-most-once confidential alerts to ADMIN_CHAT_IDS. */
export async function sendAlert(input: unknown, c: TaskContext): Promise<void> {
  const payload = (input ?? {}) as SurfaceAlertPayload;
  if (!payload.target) return;
  const admins = list(c.env.ADMIN_CHAT_IDS)
    .map((s) => Number(s))
    .filter((n) => Number.isSafeInteger(n) && n !== 0);
  if (!admins.length) return;

  const title = payload.kind === 'ingest' ? '📥 os-lab Passive Snapshot Alert' : '🚨 In-Scope Posture Drift';
  const text =
    `<b>${title} — ${escapeHtml(payload.target)}</b>\n` +
    `Score: <b>${payload.score}/100 (${escapeHtml(payload.grade)})</b>` +
    (payload.previousScore != null ? ` (was ${payload.previousScore})` : '') +
    `\nTop finding: ${escapeHtml(payload.topFinding ?? 'Review confidential findings')}`;

  const kb = payload.findingId
    ? [[
        { text: 'Confirm', callback_data: `sl:st:confirmed:${payload.findingId}` },
        { text: 'False Positive', callback_data: `sl:st:fp:${payload.findingId}` },
        { text: 'Resolved', callback_data: `sl:st:resolved:${payload.findingId}` },
      ]]
    : undefined;

  const start = payload.cursor ?? 0;
  for (let i = start; i < admins.length; i++) {
    const chatId = admins[i]!;
    try {
      await c.api.sendMessage({
        chat_id: chatId,
        text,
        parse_mode: 'HTML',
        ...(kb ? { reply_markup: { inline_keyboard: kb } } : {}),
      });
    } catch (err) {
      if (err instanceof TelegramError && err.retryAfter) {
        await c.enqueue('alert', { ...payload, cursor: i }, { delay: err.retryAfter });
        return;
      }
      log('warn', 'surface-lens alert send failed', { chatId, error: String(err) });
    }
  }
}

/** Signed HMAC-SHA256 ingest endpoint for local os-lab VM passive HTTP summaries: POST /m/surface-lens/ingest */
export async function handleLabIngest(req: Request, env: Env): Promise<Response> {
  const secret = envOf<IngestEnv>({ env }).INGEST_HMAC_SECRET ?? '';
  if (!secret) throw new HttpError(503, 'Ingest disabled (INGEST_HMAC_SECRET not configured).');

  const sig = (req.headers.get('x-surfacelens-signature') ?? '').trim().toLowerCase();
  const bodyText = await req.text();
  if (!sig || bodyText.length > 16_384) throw new HttpError(401, 'Missing signature or payload too large.');

  const expected = hex(await hmacSha256(secret, bodyText));
  if (!safeEqual(sig, expected)) throw new HttpError(401, 'Invalid HMAC signature.');

  let body: { target?: string; headers?: Record<string, string | string[]> };
  try {
    body = JSON.parse(bodyText) as { target?: string; headers?: Record<string, string | string[]> };
  } catch {
    throw new HttpError(400, 'Invalid JSON body.');
  }

  const target = String(body.target ?? '').trim().toLowerCase();
  if (!target || !body.headers || typeof body.headers !== 'object') {
    throw new HttpError(400, 'Body must include target and headers object.');
  }

  try {
    await assertInScope(env.DB, 0, 'os_lab_ingest', target);
  } catch (err) {
    if (err instanceof UserError) throw new HttpError(403, err.message);
    throw err;
  }

  const report = analyzePassiveSurface(target, body.headers);
  const findingIds = await persistAnalysis(env.DB, 0, target, 'os_lab_ingest', report);

  const severe = report.findings.find((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  if (severe) {
    await env.TASKS.send({
      name: 'alert',
      enqueuedAt: nowSec(),
      input: {
        kind: 'ingest',
        target,
        score: report.score,
        grade: report.grade,
        topFinding: severe.title,
        findingId: findingIds[0],
      },
    });
  }

  return json({ ok: true, target, score: report.score, grade: report.grade, findings: report.findings.length });
}

function assertEndpointOwner(c: EndpointContext): void {
  if (!list(c.env.ADMIN_CHAT_IDS).includes(String(c.user.id))) {
    throw new HttpError(403, 'Admins only. Confidential findings are restricted to ADMIN_CHAT_IDS.');
  }
}

const epDashboard = defineEndpoint('dashboard', async (_input: Record<string, unknown>, c: EndpointContext) => {
  assertEndpointOwner(c);
  const [scope, findings, logs] = await Promise.all([
    listScopeEntries(c.env.DB),
    c.env.DB.prepare('SELECT id, target, code, severity, title, detail, remediation, status, created_at FROM sl_findings ORDER BY id DESC LIMIT 25').all<FindingRow>(),
    c.env.DB.prepare('SELECT actor_id, action, target, decision, detail, created_at FROM sl_audit_log ORDER BY id DESC LIMIT 20').all(),
  ]);
  return { scope, findings: findings.results, logs: logs.results };
});

const epScope = defineEndpoint('scope', async (input: Record<string, unknown>, c: EndpointContext) => {
  assertEndpointOwner(c);
  const action = String(input.action ?? '');
  try {
    const parsed = normalizeScopeEntry(String(input.entry ?? ''));
    const now = nowSec();
    if (action === 'add') {
      await c.env.DB.prepare(
        'INSERT INTO sl_scope (entry, kind, added_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?) ' +
        'ON CONFLICT(entry) DO UPDATE SET updated_at = excluded.updated_at',
      ).bind(parsed.entry, parsed.kind, c.user.id, now, now).run();
      await recordAuditLog(c.env.DB, c.user.id, 'scope_add', parsed.entry, 'ALLOW', `kind=${parsed.kind}`);
      return { ok: true, entry: parsed.entry, kind: parsed.kind };
    }
    if (action === 'remove') {
      await c.env.DB.prepare('DELETE FROM sl_scope WHERE entry = ?').bind(parsed.entry).run();
      await recordAuditLog(c.env.DB, c.user.id, 'scope_remove', parsed.entry, 'ALLOW', 'Removed via Mini App');
      return { ok: true, entry: parsed.entry };
    }
    throw new HttpError(400, 'Action must be add or remove.');
  } catch (err) {
    if (err instanceof UserError) throw new HttpError(400, err.message);
    throw err;
  }
});

const epInspect = defineEndpoint('inspect', async (input: Record<string, unknown>, c: EndpointContext) => {
  assertEndpointOwner(c);
  try {
    const { report } = await runPassiveInspect(c, c.user.id, String(input.url ?? ''));
    return report;
  } catch (err) {
    if (err instanceof UserError) throw new HttpError(403, err.message);
    throw err;
  }
});

const epOfflineAnalyze = defineEndpoint('offlineAnalyze', async (input: Record<string, unknown>, _c: EndpointContext) => {
  try {
    const headers = parseRawHeaders(String(input.rawHeaders ?? ''));
    return analyzePassiveSurface('offline-sandbox', headers);
  } catch (err) {
    if (err instanceof UserError) throw new HttpError(400, err.message);
    throw err;
  }
});

const epTriage = defineEndpoint('triage', async (input: Record<string, unknown>, c: EndpointContext) => {
  assertEndpointOwner(c);
  const id = Number(input.id);
  const status = String(input.status ?? '');
  if (!Number.isSafeInteger(id) || id <= 0 || !['open', 'confirmed', 'fp', 'resolved'].includes(status)) {
    throw new HttpError(400, 'Valid finding id and status (open|confirmed|fp|resolved) required.');
  }
  await c.env.DB.prepare('UPDATE sl_findings SET status = ?, updated_at = ? WHERE id = ?').bind(status, nowSec(), id).run();
  await recordAuditLog(c.env.DB, c.user.id, 'triage', `finding:${id}`, 'ALLOW', `status=${status}`);
  return { ok: true, id, status };
});

const epReport = defineEndpoint('report', async (input: Record<string, unknown>, c: EndpointContext) => {
  assertEndpointOwner(c);
  const target = String(input.target ?? '').trim().toLowerCase();
  try {
    await assertInScope(c.env.DB, c.user.id, 'report', target);
  } catch (err) {
    if (err instanceof UserError) throw new HttpError(403, err.message);
    throw err;
  }
  const cacheKey = `${REPORT_CACHE_PREFIX}${target}`;
  const cached = await c.env.CACHE.get(cacheKey);
  if (cached) return { target, markdown: cached, cached: true };

  const [snap, findings] = await Promise.all([
    c.env.DB.prepare('SELECT score, grade FROM sl_snapshots WHERE target = ? ORDER BY id DESC LIMIT 1').bind(target).first<{ score: number; grade: string }>(),
    c.env.DB.prepare('SELECT id, code, severity, title, detail, remediation, status FROM sl_findings WHERE target = ? ORDER BY id DESC LIMIT 30').bind(target).all<FindingRow>(),
  ]);
  const md = buildFindingReportMarkdown(target, snap?.score ?? 100, snap?.grade ?? 'A', findings.results);
  await tryKvPut(c.env.CACHE, cacheKey, md, REPORT_TTL_SEC);
  return { target, markdown: md, cached: false };
});

export default defineModule({
  name: 'surface-lens',
  commands: [
    { command: 'scope', description: { tr: 'Yetkili kapsam izin listesini yönet (admin)', en: 'Manage authorized engagement scope (admin)' }, admin: true },
    { command: 'roe', description: { tr: 'Angajman Kurallarını (RoE) ve aktif kapsamı göster', en: 'Show Rules of Engagement (RoE) and active scope' } },
    { command: 'inspect', description: { tr: 'Kapsam içi pasif CSP/CORS/Cookie denetimi (admin)', en: 'Run scope-gated passive CSP/CORS/Cookie audit (admin)' }, admin: true },
    { command: 'findings', description: { tr: 'Gizli bulguları listele ve triyajla (admin)', en: 'List and triage confidential findings (admin)' }, admin: true },
    { command: 'auditlog', description: { tr: 'Hedef işlem denetim günlüğünü göster (admin)', en: 'Show immutable target audit log (admin)' }, admin: true },
    { command: 'report', description: { tr: 'Sanitize Markdown pentest raporu üret (admin)', en: 'Export sanitized Markdown finding report (admin)' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('scope', guarded(ownerOnly(), async (c, cmd) => {
      const [sub = 'list', raw = ''] = cmd.args.trim().split(/\s+/);
      const actorId = c.userId ?? 0;
      const now = nowSec();
      if (sub === 'list') {
        const rows = await listScopeEntries(c.env.DB);
        if (!rows.length) return c.reply(c.t('scope_empty'));
        const lines = rows.map(
          (row) => `• <code>${escapeHtml(row.entry)}</code> [${row.kind}]` + (row.last_score != null ? ` — ${row.last_score}/100` : ''),
        );
        return c.reply(`<b>Authorized Engagement Scope (Fail-Closed)</b>\n\n${lines.join('\n')}`);
      }
      if (sub === 'add') {
        const parsed = normalizeScopeEntry(raw);
        await c.env.DB.prepare(
          'INSERT INTO sl_scope (entry, kind, added_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?) ' +
          'ON CONFLICT(entry) DO UPDATE SET updated_at = excluded.updated_at',
        ).bind(parsed.entry, parsed.kind, actorId, now, now).run();
        await recordAuditLog(c.env.DB, actorId, 'scope_add', parsed.entry, 'ALLOW', `kind=${parsed.kind}`);
        return c.reply(c.t('scope_added', { entry: escapeHtml(parsed.entry), kind: parsed.kind }));
      }
      if (sub === 'remove') {
        const parsed = normalizeScopeEntry(raw);
        await c.env.DB.prepare('DELETE FROM sl_scope WHERE entry = ?').bind(parsed.entry).run();
        await recordAuditLog(c.env.DB, actorId, 'scope_remove', parsed.entry, 'ALLOW', 'Removed via command');
        return c.reply(c.t('scope_removed', { entry: escapeHtml(parsed.entry) }));
      }
      return c.reply(c.t('scope_usage'));
    }));

    r.onCommand('roe', async (c) => {
      const rows = await listScopeEntries(c.env.DB);
      const scopeSummary = rows.length ? rows.map((r) => `<code>${escapeHtml(r.entry)}</code>`).join(', ') : '<i>EMPTY — fail-closed (0 ops allowed)</i>';
      return c.reply(
        `<b>Surface Lens — Rules of Engagement (MYO062 / WPT-20)</b>\n\n` +
        `• <b>Scope First (Fail-Closed):</b> ${scopeSummary}\n` +
        `• <b>Passive Only from Cloud:</b> Single passive GET (no redirects, no port scanning, no fuzzing, no exploitation).\n` +
        `• <b>Local os-lab VMs:</b> Report passive summaries only via HMAC-signed <code>/m/surface-lens/ingest</code>.\n` +
        `• <b>Confidentiality:</b> Cookie/Auth values are stripped before storage; findings visible only to <code>ADMIN_CHAT_IDS</code>.\n` +
        `• <b>Retention &amp; Wipe:</b> 30-day automatic cleanup + immediate deletion via <code>/forget</code>.`,
      );
    });

    r.onCommand('inspect', guarded(ownerOnly(), async (c, cmd) => {
      const targetUrl = cmd.args.trim().split(/\s+/)[0] ?? '';
      if (!targetUrl) return c.reply(c.t('inspect_usage'));
      const { report, findingIds } = await runPassiveInspect(c, c.userId ?? 0, targetUrl);
      const firstId = findingIds[0];
      if (firstId) {
        return c.replyWithKeyboard(formatReportHtml(report), [[
          { text: 'Confirm #1', data: `sl:st:confirmed:${firstId}` },
          { text: 'False Positive', data: `sl:st:fp:${firstId}` },
          { text: 'Resolved', data: `sl:st:resolved:${firstId}` },
        ]]);
      }
      return c.reply(formatReportHtml(report));
    }));

    r.onCommand('findings', guarded(ownerOnly(), async (c, cmd) => {
      const filterHost = cmd.args.trim().toLowerCase();
      const { results } = filterHost
        ? await c.env.DB.prepare(
            'SELECT id, target, code, severity, title, status FROM sl_findings WHERE target = ? ORDER BY id DESC LIMIT 10',
          ).bind(filterHost).all<FindingRow>()
        : await c.env.DB.prepare(
            'SELECT id, target, code, severity, title, status FROM sl_findings ORDER BY id DESC LIMIT 10',
          ).all<FindingRow>();
      if (!results.length) return c.reply(c.t('findings_empty'));
      const lines = results.map(
        (f) => `• <b>#${f.id} [${f.severity}] ${escapeHtml(f.code)}</b> (${escapeHtml(f.target)}) — ${escapeHtml(f.title)} [<i>${f.status}</i>]`,
      );
      const top = results[0]!;
      return c.replyWithKeyboard(`<b>Confidential Findings (Admin-Only)</b>\n\n${lines.join('\n')}`, [[
        { text: `Confirm #${top.id}`, data: `sl:st:confirmed:${top.id}` },
        { text: `FP #${top.id}`, data: `sl:st:fp:${top.id}` },
        { text: `Resolve #${top.id}`, data: `sl:st:resolved:${top.id}` },
      ]]);
    }));

    r.onCommand('auditlog', guarded(ownerOnly(), async (c) => {
      const { results } = await c.env.DB.prepare(
        'SELECT actor_id, action, target, decision, detail, created_at FROM sl_audit_log ORDER BY id DESC LIMIT 12',
      ).all<{ actor_id: number; action: string; target: string; decision: string; detail: string; created_at: number }>();
      if (!results.length) return c.reply(c.t('auditlog_empty'));
      const lines = results.map(
        (l) => `• <b>[${escapeHtml(l.decision)}]</b> <code>${escapeHtml(l.action)}</code> → <code>${escapeHtml(l.target)}</code> (${escapeHtml(l.detail)})`,
      );
      return c.reply(`<b>Surface Lens Audit Log</b>\n\n${lines.join('\n')}`);
    }));

    r.onCommand('report', guarded(ownerOnly(), async (c, cmd) => {
      const target = cmd.args.trim().split(/\s+/)[0]?.toLowerCase() ?? '';
      if (!target) return c.reply(c.t('report_usage'));
      await assertInScope(c.env.DB, c.userId ?? 0, 'report', target);
      const [snap, findings] = await Promise.all([
        c.env.DB.prepare('SELECT score, grade FROM sl_snapshots WHERE target = ? ORDER BY id DESC LIMIT 1').bind(target).first<{ score: number; grade: string }>(),
        c.env.DB.prepare('SELECT id, code, severity, title, detail, remediation, status FROM sl_findings WHERE target = ? ORDER BY id DESC LIMIT 20').bind(target).all<FindingRow>(),
      ]);
      const md = buildFindingReportMarkdown(target, snap?.score ?? 100, snap?.grade ?? 'A', findings.results);
      await tryKvPut(c.env.CACHE, `${REPORT_CACHE_PREFIX}${target}`, md, REPORT_TTL_SEC);
      return c.reply(`<pre>${escapeHtml(md.slice(0, 3500))}</pre>`);
    }));

    r.onCallbackPrefix('sl:', async (c, { rest }) => {
      if (!isGlobalAdmin(c)) return c.answer('Admins only.', { show_alert: true });
      const parts = rest.split(':');
      if (parts[0] === 'st' && parts.length === 3) {
        const status = parts[1]!;
        const id = Number(parts[2]);
        if (!['confirmed', 'fp', 'resolved'].includes(status) || !Number.isSafeInteger(id) || id <= 0) {
          return c.answer('Invalid triage action.', { show_alert: true });
        }
        await c.env.DB.prepare('UPDATE sl_findings SET status = ?, updated_at = ? WHERE id = ?').bind(status, nowSec(), id).run();
        await recordAuditLog(c.env.DB, c.userId ?? 0, 'triage', `finding:${id}`, 'ALLOW', `status=${status}`);
        await c.answer(`Finding #${id} → ${status}`);
        return c.reply(`Updated finding <b>#${id}</b> status to <code>${escapeHtml(status)}</code>.`);
      }
      return c.answer('Unknown action.');
    });
  },
  routes: [
    { method: 'POST', path: '/ingest', handler: handleLabIngest },
  ],
  schedules: {
    '0 */6 * * *': driftWatch,
  },
  tasks: {
    alert: sendAlert,
  },
  endpoints: {
    dashboard: epDashboard,
    scope: epScope,
    inspect: epInspect,
    offlineAnalyze: epOfflineAnalyze,
    triage: epTriage,
    report: epReport,
  },
  privacy: {
    tr: 'surface-lens yalnızca yetkili kapsam listesini, değerleri maskelenmiş pasif HTTP başlık özetlerini, gizli bulguları ve 30 günlük denetim kaydını saklar; /forget tüm verilerinizi siler.',
    en: 'surface-lens stores only authorized scope entries, redacted passive HTTP header summaries, confidential findings (admin-only), and 30-day audit logs; /forget deletes all your data.',
  },
  async forget(db, userId) {
    await db.batch([
      db.prepare('DELETE FROM sl_scope WHERE added_by = ?').bind(userId),
      db.prepare('DELETE FROM sl_snapshots WHERE actor_id = ?').bind(userId),
      db.prepare('DELETE FROM sl_findings WHERE actor_id = ?').bind(userId),
      db.prepare('DELETE FROM sl_audit_log WHERE actor_id = ?').bind(userId),
    ]);
  },
  async cleanup(c) {
    const cutoff = nowSec() - RETENTION_SEC;
    const [s, f, l] = await c.env.DB.batch([
      c.env.DB.prepare('DELETE FROM sl_snapshots WHERE created_at < ?').bind(cutoff),
      c.env.DB.prepare('DELETE FROM sl_findings WHERE created_at < ?').bind(cutoff),
      c.env.DB.prepare('DELETE FROM sl_audit_log WHERE created_at < ?').bind(cutoff),
    ]);
    return {
      sl_snapshots: s?.meta?.changes ?? 0,
      sl_findings: f?.meta?.changes ?? 0,
      sl_audit_log: l?.meta?.changes ?? 0,
    };
  },
});

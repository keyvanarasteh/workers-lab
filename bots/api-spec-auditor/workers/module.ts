import {
  defineEndpoint,
  defineModule,
  escapeHtml,
  guarded,
  HttpError,
  isGlobalAdmin,
  list,
  log,
  nowSec,
  ownerOnly,
  TelegramError,
  UserError,
  webAppBtn,
  type BotContext,
  type EndpointContext,
  type TaskContext,
} from '@workers-lab/engine';
import {
  auditSpecText,
  diffSnapshots,
  fetchPassiveSpec,
  normalizeScopePattern,
  normalizeSpecName,
  renderMarkdownReport,
  validateInScopeUrl,
  type AuditResult,
  type DriftDiff,
  type FindingStatus,
  type SnapshotSummary,
} from './auditor';
import { en, tr } from './locales';

const REPORT_CACHE_PREFIX = 'asa:report:';
const REPORT_CACHE_TTL_SEC = 3_600;
const RETENTION_SEC = 30 * 86_400;
const VALID_STATUSES = new Set<FindingStatus>(['open', 'confirmed', 'accepted', 'false_positive']);

export interface DriftAlertPayload {
  ownerId: number;
  specName: string;
  specHash: string;
  critical: number;
  high: number;
  addedUnauthenticated: string[];
  removedAuth: string[];
  cursor?: number;
}

interface ScopeRow {
  pattern: string;
  note: string;
  created_at: number;
}

interface SpecRow {
  owner_id: number;
  name: string;
  source_url: string;
  spec_kind: string;
  last_hash: string;
  last_run_at: number;
}

interface SnapshotRow {
  id: number;
  spec_kind: string;
  spec_hash: string;
  endpoint_count: number;
  summary_json: string;
  created_at: number;
}

interface FindingRow {
  id: number;
  spec_name: string;
  rule_id: string;
  owasp: string;
  severity: string;
  endpoint: string;
  title: string;
  detail: string;
  remediation: string;
  status: string;
  created_at: number;
}

interface AuditLogRow {
  actor_id: number;
  action: string;
  target: string;
  outcome: string;
  detail: string;
  created_at: number;
}

/** KV allows 1,000 writes/day per account; cache report only on demand and never fail on refused writes. */
async function tryPutCache(cache: KVNamespace, key: string, value: string): Promise<boolean> {
  try {
    await cache.put(key, value, { expirationTtl: REPORT_CACHE_TTL_SEC });
    return true;
  } catch (e) {
    log('warn', 'api-spec-auditor cache write refused', { key, error: String(e) });
    return false;
  }
}

function requireEndpointAdmin(c: EndpointContext): number {
  const admins = list(c.env.ADMIN_CHAT_IDS);
  if (!admins.includes(String(c.user.id))) {
    throw new HttpError(403, 'Admins only — confidential pentest findings require authorized admin identity.');
  }
  return c.user.id;
}

async function recordAudit(
  db: D1Database,
  ownerId: number,
  actorId: number,
  action: string,
  target: string,
  outcome: string,
  detail = '',
): Promise<void> {
  await db
    .prepare(
      'INSERT INTO asa_audit_log (owner_id, actor_id, action, target, outcome, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    )
    .bind(ownerId, actorId, action, target.slice(0, 200), outcome, detail.slice(0, 240), nowSec())
    .run();
}

async function listScopePatterns(db: D1Database, ownerId: number): Promise<string[]> {
  const { results } = await db
    .prepare('SELECT pattern FROM asa_scopes WHERE owner_id = ? ORDER BY pattern ASC')
    .bind(ownerId)
    .all<{ pattern: string }>();
  return results.map((r) => r.pattern);
}

async function persistAuditResult(
  c: BotContext,
  ownerId: number,
  specName: string,
  sourceUrl: string,
  result: AuditResult,
): Promise<{ diff: DriftDiff | null; queuedAlert: boolean }> {
  const now = nowSec();
  const prevRow = await c.env.DB.prepare(
    'SELECT id, spec_kind, spec_hash, endpoint_count, summary_json, created_at FROM asa_snapshots WHERE owner_id = ? AND spec_name = ? ORDER BY id DESC LIMIT 1',
  )
    .bind(ownerId, specName)
    .first<SnapshotRow>();

  let prevSummary: SnapshotSummary | null = null;
  if (prevRow?.summary_json) {
    try {
      prevSummary = JSON.parse(prevRow.summary_json) as SnapshotSummary;
    } catch {
      prevSummary = null;
    }
  }

  const diff = prevSummary ? diffSnapshots(prevSummary, result.summary) : null;

  await c.env.DB.prepare(
    'INSERT INTO asa_specs (owner_id, name, source_url, spec_kind, last_hash, last_run_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?) ' +
      'ON CONFLICT(owner_id, name) DO UPDATE SET spec_kind = excluded.spec_kind, last_hash = excluded.last_hash, last_run_at = excluded.last_run_at',
  )
    .bind(ownerId, specName, sourceUrl, result.specKind, result.specHash, now, now)
    .run();

  await c.env.DB.prepare(
    'INSERT INTO asa_snapshots (owner_id, spec_name, spec_kind, spec_hash, endpoint_count, summary_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
  )
    .bind(ownerId, specName, result.specKind, result.specHash, result.summary.endpoints.length, JSON.stringify(result.summary), now)
    .run();

  // Persist findings in batches to stay well below D1's 50-queries-per-invocation limit.
  const statements = result.findings.slice(0, 60).map((f) =>
    c.env.DB.prepare(
      'INSERT INTO asa_findings (owner_id, spec_name, rule_id, owasp, severity, endpoint, title, detail, remediation, status, fingerprint, created_at, updated_at) ' +
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?) " +
        'ON CONFLICT(owner_id, spec_name, fingerprint) DO UPDATE SET severity = excluded.severity, title = excluded.title, detail = excluded.detail, updated_at = excluded.updated_at',
    ).bind(
      ownerId,
      specName,
      f.ruleId,
      f.owasp,
      f.severity,
      f.endpoint,
      f.title,
      f.detail,
      f.remediation,
      f.fingerprint,
      now,
      now,
    ),
  );
  if (statements.length > 0) {
    await c.env.DB.batch(statements);
  }

  const shouldAlert =
    result.summary.counts.critical > 0 ||
    result.summary.counts.high > 0 ||
    Boolean(diff?.hasCriticalDrift);

  let queuedAlert = false;
  if (shouldAlert) {
    await c.enqueue('notifyDrift', {
      ownerId,
      specName,
      specHash: result.specHash,
      critical: result.summary.counts.critical,
      high: result.summary.counts.high,
      addedUnauthenticated: diff?.addedUnauthenticated ?? [],
      removedAuth: diff?.removedAuth ?? [],
    } satisfies DriftAlertPayload);
    queuedAlert = true;
  }

  return { diff, queuedAlert };
}

function severityBadge(sev: string): string {
  switch (sev) {
    case 'critical':
      return '🔴';
    case 'high':
      return '🟠';
    case 'medium':
      return '🟡';
    default:
      return '🔵';
  }
}

function formatDiffHtml(specName: string, diff: DriftDiff): string {
  const lines = [`<b>Spec Drift — ${escapeHtml(specName)}</b>`];
  if (diff.addedUnauthenticated.length) {
    lines.push(`\n🚨 <b>Newly Added Unauthenticated (${diff.addedUnauthenticated.length}):</b>`);
    for (const e of diff.addedUnauthenticated.slice(0, 8)) lines.push(`  • <code>${escapeHtml(e)}</code>`);
  }
  if (diff.removedAuth.length) {
    lines.push(`\n🚨 <b>Authentication Removed (${diff.removedAuth.length}):</b>`);
    for (const e of diff.removedAuth.slice(0, 8)) lines.push(`  • <code>${escapeHtml(e)}</code>`);
  }
  if (diff.newSensitiveFields.length) {
    lines.push(`\n⚠️ <b>New Sensitive Response Fields (${diff.newSensitiveFields.length}):</b>`);
    for (const s of diff.newSensitiveFields.slice(0, 6)) {
      lines.push(`  • <code>${escapeHtml(s.endpoint)}</code>: ${escapeHtml(s.fields.join(', '))}`);
    }
  }
  lines.push(
    `\n➕ Added: <b>${diff.addedEndpoints.length}</b> · ➖ Removed: <b>${diff.removedEndpoints.length}</b>`,
  );
  if (!diff.addedEndpoints.length && !diff.removedEndpoints.length && !diff.hasCriticalDrift) {
    lines.push('No endpoint or security drift detected between the last two snapshots.');
  }
  return lines.join('\n');
}

/** At-most-once admin alert fan-out with flood-control backoff. */
export async function sendDriftAlert(input: unknown, c: TaskContext): Promise<void> {
  const payload = (input ?? {}) as DriftAlertPayload;
  if (!payload.specName) return;

  const adminIds = list(c.env.ADMIN_CHAT_IDS)
    .map((x) => Number(x))
    .filter((n) => Number.isSafeInteger(n) && n > 0);
  if (!adminIds.length) return;

  const start = payload.cursor ?? 0;
  const lines = [
    `🛡️ <b>API Spec Auditor Alert — ${escapeHtml(payload.specName)}</b>`,
    `SHA-256: <code>${escapeHtml(payload.specHash.slice(0, 12))}</code>`,
    `🔴 Critical: <b>${payload.critical}</b> · 🟠 High: <b>${payload.high}</b>`,
  ];
  if (payload.addedUnauthenticated.length) {
    lines.push(`🚨 New unauthenticated endpoints: ${payload.addedUnauthenticated.slice(0, 5).map((e) => `<code>${escapeHtml(e)}</code>`).join(', ')}`);
  }
  if (payload.removedAuth.length) {
    lines.push(`🚨 Auth removed on: ${payload.removedAuth.slice(0, 5).map((e) => `<code>${escapeHtml(e)}</code>`).join(', ')}`);
  }
  const text = lines.join('\n');

  for (let i = start; i < adminIds.length; i++) {
    const chatId = adminIds[i]!;
    try {
      await c.api.sendMessage({ chat_id: chatId, text, parse_mode: 'HTML' });
    } catch (err) {
      if (err instanceof TelegramError && err.retryAfter) {
        await c.enqueue('notifyDrift', { ...payload, cursor: i }, { delay: err.retryAfter });
        return;
      }
      log('warn', 'api-spec-auditor alert delivery failed', { chatId, error: String(err) });
    }
  }
}

/** Scheduled 12-hour passive spec drift watcher + 30-day retention cleanup. */
export async function runDriftWatchAndCleanup(c: BotContext, fetchImpl: typeof fetch = fetch): Promise<{ checked: number; skipped: number; purged: number }> {
  const cutoff = nowSec() - RETENTION_SEC;
  let purged = 0;
  const delFindings = await c.env.DB.prepare('DELETE FROM asa_findings WHERE updated_at < ?').bind(cutoff).run();
  const delSnaps = await c.env.DB.prepare('DELETE FROM asa_snapshots WHERE created_at < ?').bind(cutoff).run();
  const delLogs = await c.env.DB.prepare('DELETE FROM asa_audit_log WHERE created_at < ?').bind(cutoff).run();
  purged = (delFindings.meta?.changes ?? 0) + (delSnaps.meta?.changes ?? 0) + (delLogs.meta?.changes ?? 0);

  const { results: specs } = await c.env.DB.prepare(
    "SELECT owner_id, name, source_url, spec_kind, last_hash, last_run_at FROM asa_specs WHERE source_url != '' LIMIT 20",
  ).all<SpecRow>();

  let checked = 0;
  let skipped = 0;
  for (const spec of specs) {
    const scopes = await listScopePatterns(c.env.DB, spec.owner_id);
    const check = validateInScopeUrl(spec.source_url, scopes);
    if (!check.ok) {
      skipped += 1;
      await recordAudit(c.env.DB, spec.owner_id, 0, 'cron_drift', spec.source_url, 'scope_refused', check.reason ?? '');
      continue;
    }
    try {
      const fetched = await fetchPassiveSpec(spec.source_url, scopes, fetchImpl);
      const result = await auditSpecText(fetched.text);
      checked += 1;
      if (result.specHash !== spec.last_hash) {
        await persistAuditResult(c, spec.owner_id, spec.name, spec.source_url, result);
        await recordAudit(c.env.DB, spec.owner_id, 0, 'cron_drift', spec.source_url, 'drift_detected', result.specHash.slice(0, 12));
      } else {
        await recordAudit(c.env.DB, spec.owner_id, 0, 'cron_drift', spec.source_url, 'unchanged', result.specHash.slice(0, 12));
      }
    } catch (e) {
      skipped += 1;
      await recordAudit(c.env.DB, spec.owner_id, 0, 'cron_drift', spec.source_url, 'error', String(e).slice(0, 160));
    }
  }
  return { checked, skipped, purged };
}

// --- Mini App Endpoints (ALL strictly gated to ADMIN_CHAT_IDS) ---

const epDashboard = defineEndpoint('asaDashboard', async (_input: Record<string, unknown>, c: EndpointContext) => {
  const ownerId = requireEndpointAdmin(c);
  const { results: scopes } = await c.env.DB.prepare(
    'SELECT pattern, note, created_at FROM asa_scopes WHERE owner_id = ? ORDER BY pattern ASC',
  ).bind(ownerId).all<ScopeRow>();
  const { results: specs } = await c.env.DB.prepare(
    'SELECT name, source_url, spec_kind, last_hash, last_run_at FROM asa_specs WHERE owner_id = ? ORDER BY last_run_at DESC LIMIT 20',
  ).bind(ownerId).all<SpecRow>();
  const { results: findings } = await c.env.DB.prepare(
    'SELECT id, spec_name, rule_id, owasp, severity, endpoint, title, detail, remediation, status, created_at FROM asa_findings WHERE owner_id = ? ORDER BY id DESC LIMIT 60',
  ).bind(ownerId).all<FindingRow>();
  const { results: logs } = await c.env.DB.prepare(
    'SELECT actor_id, action, target, outcome, detail, created_at FROM asa_audit_log WHERE owner_id = ? ORDER BY id DESC LIMIT 20',
  ).bind(ownerId).all<AuditLogRow>();
  return { scopes, specs, findings, logs };
});

const epScope = defineEndpoint('asaScope', async (input: Record<string, unknown>, c: EndpointContext) => {
  const ownerId = requireEndpointAdmin(c);
  const action = String(input.action ?? 'add');
  const pattern = normalizeScopePattern(String(input.pattern ?? ''));
  const note = String(input.note ?? '').trim().slice(0, 120);
  if (action === 'del') {
    await c.env.DB.prepare('DELETE FROM asa_scopes WHERE owner_id = ? AND pattern = ?').bind(ownerId, pattern).run();
    await recordAudit(c.env.DB, ownerId, ownerId, 'scope_del', pattern, 'ok');
    return { removed: pattern };
  }
  await c.env.DB.prepare(
    'INSERT INTO asa_scopes (owner_id, pattern, note, created_at) VALUES (?, ?, ?, ?) ' +
      'ON CONFLICT(owner_id, pattern) DO UPDATE SET note = excluded.note',
  ).bind(ownerId, pattern, note, nowSec()).run();
  await recordAudit(c.env.DB, ownerId, ownerId, 'scope_add', pattern, 'ok', note);
  return { added: pattern };
});

const epAudit = defineEndpoint('asaAudit', async (input: Record<string, unknown>, c: EndpointContext) => {
  const ownerId = requireEndpointAdmin(c);
  const specName = normalizeSpecName(String(input.name ?? 'pasted-spec'));
  const rawSpec = typeof input.specText === 'string' ? input.specText.trim() : '';
  const rawUrl = typeof input.url === 'string' ? input.url.trim() : '';

  let specText = rawSpec;
  let sourceUrl = '';
  if (!specText && rawUrl) {
    const scopes = await listScopePatterns(c.env.DB, ownerId);
    const check = validateInScopeUrl(rawUrl, scopes);
    if (!check.ok) {
      await recordAudit(c.env.DB, ownerId, ownerId, 'miniapp_audit', rawUrl, 'scope_refused', check.reason ?? '');
      throw new HttpError(403, check.reason ?? 'Scope refused.');
    }
    const fetched = await fetchPassiveSpec(rawUrl, scopes);
    specText = fetched.text;
    sourceUrl = fetched.url;
  }
  if (!specText) throw new HttpError(400, 'Provide either specText (offline paste) or an allow-listed url.');

  const result = await auditSpecText(specText);
  const { diff } = await persistAuditResult(c, ownerId, specName, sourceUrl, result);
  await recordAudit(
    c.env.DB,
    ownerId,
    ownerId,
    'miniapp_audit',
    sourceUrl || `offline:${specName}`,
    'ok',
    `endpoints=${result.summary.endpoints.length},findings=${result.findings.length}`,
  );
  return { specName, specHash: result.specHash, summary: result.summary, findings: result.findings, diff };
});

const epTriage = defineEndpoint('asaTriage', async (input: Record<string, unknown>, c: EndpointContext) => {
  const ownerId = requireEndpointAdmin(c);
  const id = Number(input.id);
  const status = String(input.status ?? '') as FindingStatus;
  if (!Number.isInteger(id) || id <= 0) throw new HttpError(400, 'Invalid finding id.');
  if (String(input.action ?? '') === 'delete') {
    await c.env.DB.prepare('DELETE FROM asa_findings WHERE owner_id = ? AND id = ?').bind(ownerId, id).run();
    await recordAudit(c.env.DB, ownerId, ownerId, 'finding_del', `finding:${id}`, 'ok');
    return { deleted: id };
  }
  if (!VALID_STATUSES.has(status)) throw new HttpError(400, 'Invalid status.');
  await c.env.DB.prepare('UPDATE asa_findings SET status = ?, updated_at = ? WHERE owner_id = ? AND id = ?')
    .bind(status, nowSec(), ownerId, id)
    .run();
  await recordAudit(c.env.DB, ownerId, ownerId, 'finding_triage', `finding:${id}`, 'ok', status);
  return { id, status };
});

const epReport = defineEndpoint('asaReport', async (input: Record<string, unknown>, c: EndpointContext) => {
  const ownerId = requireEndpointAdmin(c);
  const specName = normalizeSpecName(String(input.name ?? ''));
  const snap = await c.env.DB.prepare(
    'SELECT spec_hash, summary_json FROM asa_snapshots WHERE owner_id = ? AND spec_name = ? ORDER BY id DESC LIMIT 1',
  ).bind(ownerId, specName).first<{ spec_hash: string; summary_json: string }>();
  if (!snap) throw new HttpError(404, `No audit snapshots found for "${specName}".`);

  const { results: findings } = await c.env.DB.prepare(
    'SELECT rule_id, owasp, severity, endpoint, title, status, remediation FROM asa_findings WHERE owner_id = ? AND spec_name = ? ORDER BY id ASC',
  ).bind(ownerId, specName).all<{ rule_id: string; owasp: string; severity: string; endpoint: string; title: string; status: string; remediation: string }>();

  const summary = JSON.parse(snap.summary_json) as SnapshotSummary;
  const markdown = renderMarkdownReport(
    specName,
    snap.spec_hash,
    summary,
    findings.map((f) => ({
      ruleId: f.rule_id,
      owasp: f.owasp,
      severity: f.severity,
      endpoint: f.endpoint,
      title: f.title,
      status: f.status,
      remediation: f.remediation,
    })),
  );
  await tryPutCache(c.env.CACHE, `${REPORT_CACHE_PREFIX}${ownerId}:${specName}`, markdown);
  await recordAudit(c.env.DB, ownerId, ownerId, 'report_export', specName, 'ok');
  return { specName, specHash: snap.spec_hash, markdown };
});

export default defineModule({
  name: 'api-spec-auditor',
  commands: [
    { command: 'roe', description: { tr: 'Angajman kurallarını (RoE) göster', en: 'Show Rules of Engagement (RoE)' } },
    { command: 'studio', description: { tr: 'API Spec Auditor Mini App stüdyosunu aç', en: 'Open API Spec Auditor Studio Mini App' }, admin: true },
    { command: 'scope_add', description: { tr: 'Yetkili kapsam alan adı ekle', en: 'Add authorized domain to scope allow-list' }, admin: true },
    { command: 'scope_list', description: { tr: 'Yetkili kapsam izin listesini göster', en: 'List authorized scope allow-list' }, admin: true },
    { command: 'scope_del', description: { tr: 'Alan adını kapsamdan kaldır', en: 'Remove domain from scope allow-list' }, admin: true },
    { command: 'spec_add', description: { tr: 'Kapsam içi OpenAPI/GraphQL spec URL kaydet', en: 'Register an in-scope spec URL' }, admin: true },
    { command: 'spec_list', description: { tr: 'Kayıtlı API spec hedeflerini listele', en: 'List registered API spec targets' }, admin: true },
    { command: 'spec_del', description: { tr: 'Kayıtlı API spec hedefini sil', en: 'Delete a registered API spec target' }, admin: true },
    { command: 'audit', description: { tr: 'Pasif OWASP API Top 10 denetimi çalıştır', en: 'Run passive OWASP API Top 10 audit' }, admin: true },
    { command: 'findings', description: { tr: 'Gizli bulguları listele ve triyaj yap', en: 'List and triage confidential findings' }, admin: true },
    { command: 'diff', description: { tr: 'Son iki snapshot arasındaki spec drift farkı', en: 'Show spec drift diff between last 2 snapshots' }, admin: true },
    { command: 'report', description: { tr: 'Sanitize edilmiş Markdown pentest raporu üret', en: 'Generate sanitized Markdown pentest report' }, admin: true },
    { command: 'auditlog', description: { tr: 'Son denetim kayıtlarını göster', en: 'Show recent target-touching audit logs' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('roe', (c) => c.reply(`${c.t('roe_title')}\n\n${c.t('roe_body')}`));

    r.onCommand('studio', guarded(ownerOnly(), async (c) => {
      const base = (c.env.PUBLIC_URL ?? '').replace(/\/+$/, '');
      if (!base || base.includes('REPLACE_WITH_')) {
        return c.reply(c.t('studio_open'));
      }
      return c.replyWithKeyboard(c.t('studio_open'), [[webAppBtn('🛡️ Open API Spec Studio', `${base}/tg/app/`)]]);
    }));

    r.onCommand('scope_add', guarded(ownerOnly(), async (c, cmd) => {
      const ownerId = c.userId!;
      const parts = cmd.args.trim().split(/\s+/);
      const pattern = normalizeScopePattern(parts[0] ?? '');
      const note = parts.slice(1).join(' ').slice(0, 120);
      await c.env.DB.prepare(
        'INSERT INTO asa_scopes (owner_id, pattern, note, created_at) VALUES (?, ?, ?, ?) ' +
          'ON CONFLICT(owner_id, pattern) DO UPDATE SET note = excluded.note',
      )
        .bind(ownerId, pattern, note, nowSec())
        .run();
      await recordAudit(c.env.DB, ownerId, ownerId, 'scope_add', pattern, 'ok', note);
      return c.reply(c.t('scope_added', { pattern: escapeHtml(pattern) }));
    }));

    r.onCommand('scope_list', guarded(ownerOnly(), async (c) => {
      const ownerId = c.userId!;
      const { results } = await c.env.DB.prepare(
        'SELECT pattern, note FROM asa_scopes WHERE owner_id = ? ORDER BY pattern ASC',
      ).bind(ownerId).all<ScopeRow>();
      if (!results.length) return c.reply(c.t('scope_empty'));
      const lines = results.map((s) => `• <code>${escapeHtml(s.pattern)}</code>${s.note ? ` — ${escapeHtml(s.note)}` : ''}`);
      return c.reply(`${c.t('scope_list_title')}\n\n${lines.join('\n')}`);
    }));

    r.onCommand('scope_del', guarded(ownerOnly(), async (c, cmd) => {
      const ownerId = c.userId!;
      const pattern = normalizeScopePattern(cmd.args.trim().split(/\s+/)[0] ?? '');
      await c.env.DB.prepare('DELETE FROM asa_scopes WHERE owner_id = ? AND pattern = ?').bind(ownerId, pattern).run();
      await recordAudit(c.env.DB, ownerId, ownerId, 'scope_del', pattern, 'ok');
      return c.reply(c.t('scope_removed', { pattern: escapeHtml(pattern) }));
    }));

    r.onCommand('spec_add', guarded(ownerOnly(), async (c, cmd) => {
      const ownerId = c.userId!;
      const [rawName, rawUrl] = cmd.args.trim().split(/\s+/);
      if (!rawName || !rawUrl) {
        throw new UserError('Usage: /spec_add <name> <https://in-scope-host/openapi.json>');
      }
      const name = normalizeSpecName(rawName);
      const scopes = await listScopePatterns(c.env.DB, ownerId);
      const check = validateInScopeUrl(rawUrl, scopes);
      if (!check.ok || !check.url) {
        await recordAudit(c.env.DB, ownerId, ownerId, 'spec_add', rawUrl, 'scope_refused', check.reason ?? '');
        return c.reply(c.t('scope_refused', { reason: escapeHtml(check.reason ?? 'Out of scope') }));
      }
      await c.env.DB.prepare(
        'INSERT INTO asa_specs (owner_id, name, source_url, spec_kind, last_hash, last_run_at, created_at) VALUES (?, ?, ?, ?, ?, 0, ?) ' +
          'ON CONFLICT(owner_id, name) DO UPDATE SET source_url = excluded.source_url',
      )
        .bind(ownerId, name, check.url, 'openapi', '', nowSec())
        .run();
      await recordAudit(c.env.DB, ownerId, ownerId, 'spec_add', check.url, 'ok', name);
      return c.reply(c.t('spec_added', { name: escapeHtml(name), url: escapeHtml(check.url) }));
    }));

    r.onCommand('spec_list', guarded(ownerOnly(), async (c) => {
      const ownerId = c.userId!;
      const { results } = await c.env.DB.prepare(
        'SELECT name, source_url, spec_kind, last_hash FROM asa_specs WHERE owner_id = ? ORDER BY name ASC',
      ).bind(ownerId).all<SpecRow>();
      if (!results.length) return c.reply(c.t('spec_empty'));
      const lines = results.map(
        (s) =>
          `• <b>${escapeHtml(s.name)}</b> (<code>${escapeHtml(s.spec_kind)}</code>)` +
          `${s.source_url ? `\n  ${escapeHtml(s.source_url)}` : ' (offline)'}` +
          `${s.last_hash ? ` · <code>${escapeHtml(s.last_hash.slice(0, 10))}</code>` : ''}`,
      );
      return c.reply(`${c.t('spec_list_title')}\n\n${lines.join('\n')}`);
    }));

    r.onCommand('spec_del', guarded(ownerOnly(), async (c, cmd) => {
      const ownerId = c.userId!;
      const name = normalizeSpecName(cmd.args.trim().split(/\s+/)[0] ?? '');
      await c.env.DB.prepare('DELETE FROM asa_specs WHERE owner_id = ? AND name = ?').bind(ownerId, name).run();
      await c.env.DB.prepare('DELETE FROM asa_snapshots WHERE owner_id = ? AND spec_name = ?').bind(ownerId, name).run();
      await c.env.DB.prepare('DELETE FROM asa_findings WHERE owner_id = ? AND spec_name = ?').bind(ownerId, name).run();
      await recordAudit(c.env.DB, ownerId, ownerId, 'spec_del', name, 'ok');
      return c.reply(c.t('spec_removed', { name: escapeHtml(name) }));
    }));

    r.onCommand('audit', guarded(ownerOnly(), async (c, cmd) => {
      const ownerId = c.userId!;
      const arg = cmd.args.trim();
      if (!arg) return c.reply(c.t('audit_usage'));

      let specName = 'inline-spec';
      let sourceUrl = '';
      let specText = '';

      if (/^https?:\/\//i.test(arg)) {
        const scopes = await listScopePatterns(c.env.DB, ownerId);
        const check = validateInScopeUrl(arg, scopes);
        if (!check.ok || !check.url) {
          await recordAudit(c.env.DB, ownerId, ownerId, 'audit_url', arg, 'scope_refused', check.reason ?? '');
          return c.reply(c.t('scope_refused', { reason: escapeHtml(check.reason ?? 'Out of scope') }));
        }
        const fetched = await fetchPassiveSpec(check.url, scopes);
        specText = fetched.text;
        sourceUrl = fetched.url;
        specName = normalizeSpecName(fetched.host.replace(/[^a-z0-9]+/gi, '-').slice(0, 30));
      } else if (!arg.includes('{') && !arg.includes('\n') && /^[a-z0-9][a-z0-9_-]{1,31}$/i.test(arg)) {
        specName = normalizeSpecName(arg);
        const spec = await c.env.DB.prepare(
          'SELECT owner_id, name, source_url, spec_kind, last_hash, last_run_at FROM asa_specs WHERE owner_id = ? AND name = ?',
        ).bind(ownerId, specName).first<SpecRow>();
        if (!spec || !spec.source_url) {
          throw new UserError(`No registered URL for "${specName}". Register with /spec_add or paste OpenAPI/GraphQL text.`);
        }
        const scopes = await listScopePatterns(c.env.DB, ownerId);
        const check = validateInScopeUrl(spec.source_url, scopes);
        if (!check.ok) {
          await recordAudit(c.env.DB, ownerId, ownerId, 'audit_spec', spec.source_url, 'scope_refused', check.reason ?? '');
          return c.reply(c.t('scope_refused', { reason: escapeHtml(check.reason ?? 'Out of scope') }));
        }
        const fetched = await fetchPassiveSpec(spec.source_url, scopes);
        specText = fetched.text;
        sourceUrl = fetched.url;
      } else {
        specText = arg;
      }

      const result = await auditSpecText(specText);
      const { diff } = await persistAuditResult(c.core, ownerId, specName, sourceUrl, result);
      await recordAudit(
        c.env.DB,
        ownerId,
        ownerId,
        'audit',
        sourceUrl || `offline:${specName}`,
        'ok',
        `kind=${result.specKind},findings=${result.findings.length}`,
      );

      const header = c.t('audit_done', {
        name: escapeHtml(specName),
        kind: escapeHtml(result.specKind),
        endpoints: String(result.summary.endpoints.length),
        hash: escapeHtml(result.specHash.slice(0, 12)),
        critical: String(result.summary.counts.critical),
        high: String(result.summary.counts.high),
        medium: String(result.summary.counts.medium),
        low: String(result.summary.counts.low),
      });

      const top = result.findings.slice(0, 6).map(
        (f) => `${severityBadge(f.severity)} <b>${escapeHtml(f.owasp)}</b> <code>${escapeHtml(f.endpoint)}</code> — ${escapeHtml(f.title)}`,
      );
      const diffLine = diff?.hasCriticalDrift
        ? `\n\n🚨 <b>Drift Alert:</b> +${diff.addedUnauthenticated.length} unauth, ${diff.removedAuth.length} auth removed`
        : '';
      const kb = [[{ text: '📋 View Findings', data: 'asa:list' }, { text: '📄 Report', data: `asa:rep:${specName}` }]];
      return c.replyWithKeyboard(
        `${header}${top.length ? `\n\n${top.join('\n')}` : ''}${diffLine}`,
        kb,
      );
    }));

    r.onCommand('findings', guarded(ownerOnly(), async (c, cmd) => {
      const ownerId = c.userId!;
      const sevFilter = cmd.args.trim().toLowerCase();
      const query = ['critical', 'high', 'medium', 'low'].includes(sevFilter)
        ? c.env.DB.prepare(
            'SELECT id, spec_name, rule_id, owasp, severity, endpoint, title, status FROM asa_findings WHERE owner_id = ? AND severity = ? ORDER BY id DESC LIMIT 8',
          ).bind(ownerId, sevFilter)
        : c.env.DB.prepare(
            'SELECT id, spec_name, rule_id, owasp, severity, endpoint, title, status FROM asa_findings WHERE owner_id = ? ORDER BY id DESC LIMIT 8',
          ).bind(ownerId);
      const { results } = await query.all<FindingRow>();
      if (!results.length) return c.reply(c.t('findings_empty'));

      const lines = results.map(
        (f) =>
          `#${f.id} ${severityBadge(f.severity)} <b>${escapeHtml(f.owasp)}</b> [${escapeHtml(f.status)}]\n` +
          `  <code>${escapeHtml(f.endpoint)}</code> — ${escapeHtml(f.title)}`,
      );
      const first = results[0]!;
      const kb = [
        [
          { text: `✅ Confirm #${first.id}`, data: `asa:st:confirmed:${first.id}` },
          { text: `🟡 Accept #${first.id}`, data: `asa:st:accepted:${first.id}` },
        ],
        [
          { text: `🚫 False Pos #${first.id}`, data: `asa:st:false_positive:${first.id}` },
          { text: `🗑 Delete #${first.id}`, data: `asa:del:${first.id}` },
        ],
      ];
      return c.replyWithKeyboard(`${c.t('findings_title')}\n\n${lines.join('\n')}`, kb);
    }));

    r.onCommand('diff', guarded(ownerOnly(), async (c, cmd) => {
      const ownerId = c.userId!;
      const name = normalizeSpecName(cmd.args.trim().split(/\s+/)[0] ?? 'inline-spec');
      const { results } = await c.env.DB.prepare(
        'SELECT summary_json FROM asa_snapshots WHERE owner_id = ? AND spec_name = ? ORDER BY id DESC LIMIT 2',
      ).bind(ownerId, name).all<{ summary_json: string }>();
      if (results.length < 2) return c.reply(c.t('diff_need_two', { name: escapeHtml(name) }));
      const latest = JSON.parse(results[0]!.summary_json) as SnapshotSummary;
      const previous = JSON.parse(results[1]!.summary_json) as SnapshotSummary;
      const diff = diffSnapshots(previous, latest);
      await recordAudit(c.env.DB, ownerId, ownerId, 'diff', name, 'ok', diff.hasCriticalDrift ? 'critical_drift' : 'clean');
      return c.reply(formatDiffHtml(name, diff));
    }));

    r.onCommand('report', guarded(ownerOnly(), async (c, cmd) => {
      const ownerId = c.userId!;
      const name = normalizeSpecName(cmd.args.trim().split(/\s+/)[0] ?? 'inline-spec');
      const snap = await c.env.DB.prepare(
        'SELECT spec_hash, summary_json FROM asa_snapshots WHERE owner_id = ? AND spec_name = ? ORDER BY id DESC LIMIT 1',
      ).bind(ownerId, name).first<{ spec_hash: string; summary_json: string }>();
      if (!snap) return c.reply(c.t('report_empty', { name: escapeHtml(name) }));

      const { results: findings } = await c.env.DB.prepare(
        'SELECT rule_id, owasp, severity, endpoint, title, status, remediation FROM asa_findings WHERE owner_id = ? AND spec_name = ? ORDER BY id ASC LIMIT 30',
      ).bind(ownerId, name).all<{ rule_id: string; owasp: string; severity: string; endpoint: string; title: string; status: string; remediation: string }>();

      const summary = JSON.parse(snap.summary_json) as SnapshotSummary;
      const md = renderMarkdownReport(
        name,
        snap.spec_hash,
        summary,
        findings.map((f) => ({
          ruleId: f.rule_id,
          owasp: f.owasp,
          severity: f.severity,
          endpoint: f.endpoint,
          title: f.title,
          status: f.status,
          remediation: f.remediation,
        })),
      );
      await tryPutCache(c.env.CACHE, `${REPORT_CACHE_PREFIX}${ownerId}:${name}`, md);
      await recordAudit(c.env.DB, ownerId, ownerId, 'report', name, 'ok');
      const preview = md.length > 3500 ? `${md.slice(0, 3500)}\n...` : md;
      return c.reply(`<pre>${escapeHtml(preview)}</pre>`);
    }));

    r.onCommand('auditlog', guarded(ownerOnly(), async (c) => {
      const ownerId = c.userId!;
      const { results } = await c.env.DB.prepare(
        'SELECT action, target, outcome, detail, created_at FROM asa_audit_log WHERE owner_id = ? ORDER BY id DESC LIMIT 12',
      ).bind(ownerId).all<AuditLogRow>();
      if (!results.length) return c.reply(c.t('auditlog_empty'));
      const lines = results.map(
        (l) => `• <b>${escapeHtml(l.action)}</b> [<code>${escapeHtml(l.outcome)}</code>] ${escapeHtml(l.target)}${l.detail ? ` (${escapeHtml(l.detail)})` : ''}`,
      );
      return c.reply(`${c.t('auditlog_title')}\n\n${lines.join('\n')}`);
    }));

    r.onCallbackPrefix('asa:', async (c, { rest }) => {
      if (!isGlobalAdmin(c)) {
        return c.answer(c.t('admins_only'), { show_alert: true });
      }
      const ownerId = c.userId!;
      if (rest === 'list') {
        await c.answer();
        const { results } = await c.env.DB.prepare(
          'SELECT id, owasp, severity, endpoint, title, status FROM asa_findings WHERE owner_id = ? ORDER BY id DESC LIMIT 8',
        ).bind(ownerId).all<FindingRow>();
        if (!results.length) return c.reply(c.t('findings_empty'));
        const lines = results.map(
          (f) => `#${f.id} ${severityBadge(f.severity)} <b>${escapeHtml(f.owasp)}</b> [${escapeHtml(f.status)}] <code>${escapeHtml(f.endpoint)}</code>`,
        );
        return c.reply(`${c.t('findings_title')}\n\n${lines.join('\n')}`);
      }
      if (rest.startsWith('rep:')) {
        await c.answer();
        const name = normalizeSpecName(rest.slice(4));
        const cached = await c.env.CACHE.get(`${REPORT_CACHE_PREFIX}${ownerId}:${name}`);
        if (cached) return c.reply(`<pre>${escapeHtml(cached.slice(0, 3500))}</pre>`);
        return c.reply(`Run <code>/report ${escapeHtml(name)}</code> to generate and cache the Markdown report.`);
      }
      if (rest.startsWith('st:')) {
        const [, statusRaw, idRaw] = rest.split(':');
        const id = Number(idRaw);
        const status = statusRaw as FindingStatus;
        if (!VALID_STATUSES.has(status) || !Number.isInteger(id) || id <= 0) {
          return c.answer(c.t('finding_not_found'), { show_alert: true });
        }
        await c.env.DB.prepare('UPDATE asa_findings SET status = ?, updated_at = ? WHERE owner_id = ? AND id = ?')
          .bind(status, nowSec(), ownerId, id)
          .run();
        await recordAudit(c.env.DB, ownerId, ownerId, 'finding_triage', `finding:${id}`, 'ok', status);
        await c.answer(`#${id} → ${status}`);
        return c.reply(c.t('finding_updated', { id: String(id), status: escapeHtml(status) }));
      }
      if (rest.startsWith('del:')) {
        const id = Number(rest.slice(4));
        if (!Number.isInteger(id) || id <= 0) return c.answer(c.t('finding_not_found'), { show_alert: true });
        await c.env.DB.prepare('DELETE FROM asa_findings WHERE owner_id = ? AND id = ?').bind(ownerId, id).run();
        await recordAudit(c.env.DB, ownerId, ownerId, 'finding_del', `finding:${id}`, 'ok');
        await c.answer(`Deleted #${id}`);
        return c.reply(c.t('finding_deleted', { id: String(id) }));
      }
      return c.answer();
    });
  },
  schedules: {
    '0 */12 * * *': async (c) => {
      await runDriftWatchAndCleanup(c);
    },
  },
  tasks: {
    notifyDrift: sendDriftAlert,
  },
  endpoints: {
    asaDashboard: epDashboard,
    asaScope: epScope,
    asaAudit: epAudit,
    asaTriage: epTriage,
    asaReport: epReport,
  },
  privacy: {
    tr: 'api-spec-auditor yalnızca yetkili kapsam alan adlarını, kayıtlı spec URL\'lerini, SHA-256 özetlerini, OWASP API Top 10 bulgularını ve denetim kayıtlarını saklar. /forget komutu tüm verilerinizi kalıcı olarak siler.',
    en: 'api-spec-auditor stores only authorized scope domains, registered spec URLs, SHA-256 snapshot summaries, OWASP API Top 10 findings, and audit logs. /forget permanently deletes all your data.',
  },
  async forget(db, userId) {
    await db.batch([
      db.prepare('DELETE FROM asa_scopes WHERE owner_id = ?').bind(userId),
      db.prepare('DELETE FROM asa_specs WHERE owner_id = ?').bind(userId),
      db.prepare('DELETE FROM asa_snapshots WHERE owner_id = ?').bind(userId),
      db.prepare('DELETE FROM asa_findings WHERE owner_id = ?').bind(userId),
      db.prepare('DELETE FROM asa_audit_log WHERE owner_id = ?').bind(userId),
    ]);
  },
});

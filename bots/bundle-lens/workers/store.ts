import { normalizeUrl, paginate, sha256Hex, UserError, type Page } from '@workers-lab/engine';
import type { AnalysisFinding } from './analyzer';

export const MAX_TARGETS_PER_CHAT = 20;
export const RETENTION_DAYS = 30;

export interface ScopeRow {
  domain: string;
  added_by: number;
  created_at: number;
}

export interface TargetRow {
  id: number;
  chat_id: number;
  url: string;
  host: string;
  added_by: number;
  last_sha256: string | null;
  last_size: number;
  last_status: number;
  sourcemap_url: string | null;
  sourcemap_exposed: number;
  drift_count: number;
  last_scanned_at: number | null;
  created_at: number;
}

export interface FindingRow {
  id: number;
  target_id: number | null;
  chat_id: number;
  url: string;
  category: string;
  rule_id: string;
  severity: string;
  line_no: number;
  masked_preview: string;
  created_at: number;
}

export interface AuditRow {
  id: number;
  actor_id: string;
  chat_id: number;
  action: string;
  target: string;
  outcome: string;
  created_at: number;
}

const HASHED_ACTOR_RE = /^u:[a-f0-9]{8}$/;

/** Deterministic anonymized actor reference (`u:<8-hex>`), idempotent for already-hashed rows. */
export async function hashActorId(actorId: number | string): Promise<string> {
  const raw = String(actorId ?? '').trim();
  if (HASHED_ACTOR_RE.test(raw)) return raw;
  const digest = await sha256Hex(`bundle-lens:actor:${raw}`);
  return `u:${digest.slice(0, 8)}`;
}

export async function listScope(db: D1Database): Promise<ScopeRow[]> {
  const { results } = await db.prepare('SELECT domain, added_by, created_at FROM bl_scope ORDER BY domain ASC').all<ScopeRow>();
  return results;
}

export async function listScopeDomains(db: D1Database): Promise<string[]> {
  const rows = await listScope(db);
  return rows.map((r) => r.domain);
}

export async function addScope(db: D1Database, domain: string, addedBy: number, now: number, maxEntries: number): Promise<void> {
  const existing = await db.prepare('SELECT domain FROM bl_scope WHERE domain = ?').bind(domain).first<{ domain: string }>();
  if (!existing) {
    const countRow = await db.prepare('SELECT COUNT(*) AS n FROM bl_scope').first<{ n: number }>();
    if ((countRow?.n ?? 0) >= maxEntries) {
      throw new UserError(`Scope allow-list reached the max limit (${maxEntries}).`);
    }
  }
  await db
    .prepare(
      'INSERT INTO bl_scope (domain, added_by, created_at) VALUES (?, ?, ?) ' +
      'ON CONFLICT(domain) DO UPDATE SET added_by = excluded.added_by',
    )
    .bind(domain, addedBy, now)
    .run();
}

export async function removeScope(db: D1Database, domain: string): Promise<boolean> {
  const res = await db.prepare('DELETE FROM bl_scope WHERE domain = ?').bind(domain).run();
  return (res.meta?.changes ?? 0) > 0;
}

export async function listTargets(db: D1Database, chatId: number): Promise<TargetRow[]> {
  const { results } = await db
    .prepare('SELECT * FROM bl_targets WHERE chat_id = ? ORDER BY id ASC')
    .bind(chatId)
    .all<TargetRow>();
  return results;
}

export async function listAllTargetsBatch(db: D1Database, afterId: number, limit: number): Promise<TargetRow[]> {
  const { results } = await db
    .prepare('SELECT * FROM bl_targets WHERE id > ? ORDER BY id ASC LIMIT ?')
    .bind(afterId, limit)
    .all<TargetRow>();
  return results;
}

export async function getTargetById(db: D1Database, chatId: number, id: number): Promise<TargetRow | null> {
  return db.prepare('SELECT * FROM bl_targets WHERE id = ? AND chat_id = ?').bind(id, chatId).first<TargetRow>();
}

export async function getTargetByUrl(db: D1Database, chatId: number, url: string): Promise<TargetRow | null> {
  return db.prepare('SELECT * FROM bl_targets WHERE chat_id = ? AND url = ?').bind(chatId, url).first<TargetRow>();
}

export async function upsertWatchedTarget(
  db: D1Database,
  params: {
    chatId: number;
    url: string;
    host: string;
    addedBy: number;
    sha256: string;
    size: number;
    status: number;
    sourcemapUrl: string | null;
    sourcemapExposed: boolean;
    now: number;
  },
): Promise<{ target: TargetRow; isNew: boolean }> {
  const existing = await getTargetByUrl(db, params.chatId, params.url);
  if (!existing) {
    const countRow = await db.prepare('SELECT COUNT(*) AS n FROM bl_targets WHERE chat_id = ?').bind(params.chatId).first<{ n: number }>();
    if ((countRow?.n ?? 0) >= MAX_TARGETS_PER_CHAT) {
      throw new UserError(`Target limit (${MAX_TARGETS_PER_CHAT}) reached for this chat. Remove a target with /unwatch.`);
    }
  }

  await db
    .prepare(
      'INSERT INTO bl_targets (chat_id, url, host, added_by, last_sha256, last_size, last_status, sourcemap_url, sourcemap_exposed, drift_count, last_scanned_at, created_at) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?) ' +
      'ON CONFLICT(chat_id, url) DO UPDATE SET ' +
      'last_sha256 = excluded.last_sha256, last_size = excluded.last_size, last_status = excluded.last_status, ' +
      'sourcemap_url = excluded.sourcemap_url, sourcemap_exposed = excluded.sourcemap_exposed, last_scanned_at = excluded.last_scanned_at',
    )
    .bind(
      params.chatId,
      params.url,
      params.host,
      params.addedBy,
      params.sha256,
      params.size,
      params.status,
      params.sourcemapUrl,
      params.sourcemapExposed ? 1 : 0,
      params.now,
      params.now,
    )
    .run();

  const row = await getTargetByUrl(db, params.chatId, params.url);
  if (!row) throw new Error('Failed to load watched target after upsert.');
  return { target: row, isNew: !existing };
}

export async function updateTargetScanState(
  db: D1Database,
  params: {
    id: number;
    sha256: string;
    size: number;
    status: number;
    sourcemapUrl: string | null;
    sourcemapExposed: boolean;
    drifted: boolean;
    now: number;
  },
): Promise<void> {
  await db
    .prepare(
      'UPDATE bl_targets SET last_sha256 = ?, last_size = ?, last_status = ?, sourcemap_url = ?, ' +
      'sourcemap_exposed = ?, drift_count = drift_count + ?, last_scanned_at = ? WHERE id = ?',
    )
    .bind(
      params.sha256,
      params.size,
      params.status,
      params.sourcemapUrl,
      params.sourcemapExposed ? 1 : 0,
      params.drifted ? 1 : 0,
      params.now,
      params.id,
    )
    .run();
}

export async function removeTarget(db: D1Database, chatId: number, idOrUrl: string): Promise<TargetRow | null> {
  const trimmed = idOrUrl.trim();
  let target: TargetRow | null = null;
  if (/^\d+$/.test(trimmed)) {
    target = await getTargetById(db, chatId, Number(trimmed));
  } else {
    const lookupUrl = normalizeUrl(trimmed) ?? trimmed;
    target = await getTargetByUrl(db, chatId, lookupUrl);
  }
  if (!target) return null;
  await db.batch([
    db.prepare('DELETE FROM bl_findings WHERE target_id = ? AND chat_id = ?').bind(target.id, chatId),
    db.prepare('DELETE FROM bl_targets WHERE id = ? AND chat_id = ?').bind(target.id, chatId),
  ]);
  return target;
}

export async function saveFindings(
  db: D1Database,
  params: {
    targetId: number | null;
    chatId: number;
    url: string;
    findings: readonly AnalysisFinding[];
    now: number;
  },
): Promise<void> {
  if (!params.findings.length) return;
  const stmts = params.findings.slice(0, 25).map((f) =>
    db
      .prepare(
        'INSERT INTO bl_findings (target_id, chat_id, url, category, rule_id, severity, line_no, masked_preview, created_at) ' +
        'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      )
      .bind(params.targetId, params.chatId, params.url, f.category, f.ruleId, f.severity, f.lineNo, f.maskedPreview, params.now),
  );
  await db.batch(stmts);
}

export function listFindingsPage(
  db: D1Database,
  chatId: number,
  targetId: number | null,
  page: number,
  size = 6,
): Promise<Page<FindingRow>> {
  if (targetId !== null) {
    return paginate<FindingRow>(
      db,
      'SELECT * FROM bl_findings WHERE chat_id = ? AND target_id = ? ORDER BY id DESC',
      [chatId, targetId],
      { page, size },
    );
  }
  return paginate<FindingRow>(
    db,
    'SELECT * FROM bl_findings WHERE chat_id = ? ORDER BY id DESC',
    [chatId],
    { page, size },
  );
}

export async function recordAudit(
  db: D1Database,
  params: { actorId: number | string; chatId: number; action: string; target: string; outcome: string; now: number },
): Promise<void> {
  const actorRef = await hashActorId(params.actorId);
  await db
    .prepare('INSERT INTO bl_audit_log (actor_id, chat_id, action, target, outcome, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .bind(actorRef, params.chatId, params.action, params.target.slice(0, 256), params.outcome.slice(0, 128), params.now)
    .run();
}

export async function listAudit(db: D1Database, chatId: number, limit = 15): Promise<AuditRow[]> {
  const { results } = await db
    .prepare('SELECT * FROM bl_audit_log WHERE chat_id = ? ORDER BY id DESC LIMIT ?')
    .bind(chatId, limit)
    .all<AuditRow>();
  return results;
}

export async function getSummaryStats(db: D1Database, limit = 10): Promise<{
  scopeCount: number;
  targetCount: number;
  findingCount: number;
  recentFindings: FindingRow[];
  targets: TargetRow[];
}> {
  const [scopeRow, targetRow, findingRow, recentFindings, targets] = await Promise.all([
    db.prepare('SELECT COUNT(*) AS n FROM bl_scope').first<{ n: number }>(),
    db.prepare('SELECT COUNT(*) AS n FROM bl_targets').first<{ n: number }>(),
    db.prepare('SELECT COUNT(*) AS n FROM bl_findings').first<{ n: number }>(),
    db.prepare('SELECT * FROM bl_findings ORDER BY id DESC LIMIT ?').bind(limit).all<FindingRow>(),
    db.prepare('SELECT * FROM bl_targets ORDER BY id DESC LIMIT ?').bind(limit).all<TargetRow>(),
  ]);
  return {
    scopeCount: scopeRow?.n ?? 0,
    targetCount: targetRow?.n ?? 0,
    findingCount: findingRow?.n ?? 0,
    recentFindings: recentFindings.results,
    targets: targets.results,
  };
}

export async function cleanupRetention(db: D1Database, now: number): Promise<{ findings: number; audit: number }> {
  const cutoff = now - RETENTION_DAYS * 86_400;
  const [fRes, aRes] = await db.batch([
    db.prepare('DELETE FROM bl_findings WHERE created_at < ?').bind(cutoff),
    db.prepare('DELETE FROM bl_audit_log WHERE created_at < ?').bind(cutoff),
  ]);
  return {
    findings: fRes?.meta?.changes ?? 0,
    audit: aRes?.meta?.changes ?? 0,
  };
}

export async function forgetUser(db: D1Database, userId: number): Promise<void> {
  const actorRef = await hashActorId(userId);
  await db.batch([
    db.prepare('DELETE FROM bl_findings WHERE chat_id = ?').bind(userId),
    db.prepare('DELETE FROM bl_targets WHERE chat_id = ? OR added_by = ?').bind(userId, userId),
    db.prepare('DELETE FROM bl_audit_log WHERE chat_id = ? OR actor_id = ? OR actor_id = ?').bind(userId, actorRef, userId),
    db.prepare('DELETE FROM bl_scope WHERE added_by = ?').bind(userId),
  ]);
}

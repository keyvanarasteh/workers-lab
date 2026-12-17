// D1 access for AuthDiff. Every query is bound; nothing user-controlled is concatenated into SQL.
import type { AuthDiffBatch } from './batch';
import type { DiffResult } from './diff';

export const RETENTION_SEC = 30 * 86_400;
export const NONCE_TTL_SEC = 600;
const nowSec = () => Math.floor(Date.now() / 1000);

export interface RunRow {
  id: string;
  admin_id: number;
  label: string;
  target_hosts: string;
  agent: string;
  roles_json: string;
  counts_json: string;
  cells_json: string;
  source: string;
  created_at: number;
}

export interface FindingRow {
  id: number;
  run_id: string;
  admin_id: number;
  req: string;
  verdict: string;
  severity: string;
  owasp: string;
  method: string;
  path_template: string;
  role: string;
  owner_role: string | null;
  evidence_json: string;
  triage: string;
  created_at: number;
}

export interface AuditRow {
  id: number;
  actor_id: number | null;
  action: string;
  target: string | null;
  result: string;
  created_at: number;
}

export async function listScope(db: D1Database): Promise<string[]> {
  const { results } = await db.prepare('SELECT host FROM ad_scope ORDER BY host').all<{ host: string }>();
  return results.map((r) => r.host);
}

export async function addScope(db: D1Database, host: string, by: number): Promise<void> {
  await db.prepare('INSERT INTO ad_scope (host, added_by, added_at) VALUES (?, ?, ?) ON CONFLICT(host) DO NOTHING')
    .bind(host, by, nowSec()).run();
}

export async function removeScope(db: D1Database, host: string): Promise<boolean> {
  const r = await db.prepare('DELETE FROM ad_scope WHERE host = ?').bind(host).run();
  return (r.meta?.changes ?? 0) > 0;
}

export async function audit(db: D1Database, actorId: number | null, action: string, target: string | null, result: string): Promise<void> {
  await db.prepare('INSERT INTO ad_audit (actor_id, action, target, result, created_at) VALUES (?, ?, ?, ?, ?)')
    .bind(actorId, action, target === null ? null : target.slice(0, 300), result, nowSec()).run();
}

/** Remembers a nonce; false when it was already used (a replayed batch). */
export async function useNonce(db: D1Database, nonce: string): Promise<boolean> {
  const r = await db.prepare('INSERT INTO ad_nonces (nonce, expires_at) VALUES (?, ?) ON CONFLICT(nonce) DO NOTHING')
    .bind(nonce, nowSec() + NONCE_TTL_SEC).run();
  return (r.meta?.changes ?? 0) > 0;
}

/** Stores one run and its findings in a single D1 batch (one round trip). Returns the run id. */
export async function saveRun(
  db: D1Database, adminId: number, batch: AuthDiffBatch, targetHosts: string[], result: DiffResult, source: string,
): Promise<string> {
  const id = crypto.randomUUID().replace(/-/g, '').slice(0, 12);
  const now = nowSec();
  const stmts = [
    db.prepare(
      'INSERT INTO ad_runs (id, admin_id, label, target_hosts, agent, roles_json, counts_json, cells_json, source, created_at) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
    ).bind(
      id, adminId, batch.label.slice(0, 128), targetHosts.join(','), batch.agent, JSON.stringify(batch.roles),
      JSON.stringify(result.counts), JSON.stringify(result.cells), source, now,
    ),
    ...result.findings.map((f) =>
      db.prepare(
        'INSERT INTO ad_findings (run_id, admin_id, req, verdict, severity, owasp, method, path_template, role, owner_role, evidence_json, created_at) ' +
        'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      ).bind(id, adminId, f.req, f.verdict, f.severity, f.owasp, f.method, f.path_template, f.role, f.owner_role, JSON.stringify(f.evidence), now),
    ),
  ];
  await db.batch(stmts);
  return id;
}

export async function listRuns(db: D1Database, adminId: number, limit = 10): Promise<RunRow[]> {
  const { results } = await db.prepare('SELECT * FROM ad_runs WHERE admin_id = ? ORDER BY created_at DESC, id LIMIT ?')
    .bind(adminId, limit).all<RunRow>();
  return results;
}

export async function listAllRuns(db: D1Database, limit = 20): Promise<RunRow[]> {
  const { results } = await db.prepare('SELECT * FROM ad_runs ORDER BY created_at DESC, id LIMIT ?')
    .bind(limit).all<RunRow>();
  return results;
}

export async function getRun(db: D1Database, adminId: number, runId: string): Promise<RunRow | null> {
  return db.prepare('SELECT * FROM ad_runs WHERE id = ? AND admin_id = ?').bind(runId, adminId).first<RunRow>();
}

/** The same admin's run just before this one, for the retest button. */
export async function previousRun(db: D1Database, adminId: number, run: RunRow): Promise<RunRow | null> {
  return db.prepare(
    'SELECT * FROM ad_runs WHERE admin_id = ? AND id <> ? AND (created_at < ? OR (created_at = ? AND id < ?)) ' +
    'ORDER BY created_at DESC, id DESC LIMIT 1',
  ).bind(adminId, run.id, run.created_at, run.created_at, run.id).first<RunRow>();
}

export async function listFindings(db: D1Database, adminId: number, runId: string): Promise<FindingRow[]> {
  const { results } = await db.prepare(
    "SELECT * FROM ad_findings WHERE run_id = ? AND admin_id = ? ORDER BY CASE severity WHEN 'high' THEN 0 ELSE 1 END, id",
  ).bind(runId, adminId).all<FindingRow>();
  return results;
}

export async function getFinding(db: D1Database, adminId: number, id: number): Promise<FindingRow | null> {
  return db.prepare('SELECT * FROM ad_findings WHERE id = ? AND admin_id = ?').bind(id, adminId).first<FindingRow>();
}

export const TRIAGE = ['new', 'confirmed', 'false_positive', 'public'] as const;
export type Triage = (typeof TRIAGE)[number];

export async function setTriage(db: D1Database, adminId: number, id: number, triage: Triage): Promise<boolean> {
  const r = await db.prepare('UPDATE ad_findings SET triage = ? WHERE id = ? AND admin_id = ?').bind(triage, id, adminId).run();
  return (r.meta?.changes ?? 0) > 0;
}

export async function deleteRun(db: D1Database, adminId: number, runId: string): Promise<boolean> {
  const [, runs] = await db.batch([
    db.prepare('DELETE FROM ad_findings WHERE run_id = ? AND admin_id = ?').bind(runId, adminId),
    db.prepare('DELETE FROM ad_runs WHERE id = ? AND admin_id = ?').bind(runId, adminId),
  ]);
  return (runs?.meta?.changes ?? 0) > 0;
}

export async function listAudit(db: D1Database, actorId: number, limit = 15, onlyRefusals = false): Promise<AuditRow[]> {
  const sql = onlyRefusals
    ? "SELECT * FROM ad_audit WHERE (actor_id = ? OR actor_id IS NULL) AND result <> 'ok' ORDER BY id DESC LIMIT ?"
    : 'SELECT * FROM ad_audit WHERE actor_id = ? OR actor_id IS NULL ORDER BY id DESC LIMIT ?';
  const { results } = await db.prepare(sql).bind(actorId, limit).all<AuditRow>();
  return results;
}

export async function listAllAudit(db: D1Database, limit = 20): Promise<AuditRow[]> {
  const { results } = await db.prepare('SELECT * FROM ad_audit ORDER BY id DESC LIMIT ?').bind(limit).all<AuditRow>();
  return results;
}

/** New findings of the last 24 hours, per admin, for the daily digest. */
export async function digestCounts(db: D1Database): Promise<{ admin_id: number; high: number; medium: number }[]> {
  const { results } = await db.prepare(
    "SELECT admin_id, SUM(severity = 'high') AS high, SUM(severity = 'medium') AS medium FROM ad_findings " +
    "WHERE created_at >= ? AND triage = 'new' GROUP BY admin_id",
  ).bind(nowSec() - 86_400).all<{ admin_id: number; high: number; medium: number }>();
  return results;
}

/** Retention: runs, findings and audit rows older than 30 days, and expired nonces. */
export async function cleanupOld(db: D1Database, now = nowSec()): Promise<Record<string, number>> {
  const cutoff = now - RETENTION_SEC;
  const res = await db.batch([
    db.prepare('DELETE FROM ad_findings WHERE created_at < ?').bind(cutoff),
    db.prepare('DELETE FROM ad_runs WHERE created_at < ?').bind(cutoff),
    db.prepare('DELETE FROM ad_audit WHERE created_at < ?').bind(cutoff),
    db.prepare('DELETE FROM ad_nonces WHERE expires_at < ?').bind(now),
  ]);
  const n = (i: number) => res[i]?.meta?.changes ?? 0;
  return { findings: n(0), runs: n(1), audit: n(2), nonces: n(3) };
}

/** /forget: everything this admin created or triggered. */
export async function forgetAdmin(db: D1Database, userId: number): Promise<void> {
  await db.batch([
    db.prepare('DELETE FROM ad_findings WHERE admin_id = ?').bind(userId),
    db.prepare('DELETE FROM ad_runs WHERE admin_id = ?').bind(userId),
    db.prepare('DELETE FROM ad_audit WHERE actor_id = ?').bind(userId),
    db.prepare('DELETE FROM ad_scope WHERE added_by = ?').bind(userId),
  ]);
}

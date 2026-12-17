// Database access for the Telegram Serverless half. Same behaviour as workers/store.ts.
// Queries filter on one column in SQL and narrow the rest in code (the sdk/db subset used here has no `and`).
import { db } from 'sdk';
import { desc, eq, gt, lt } from 'sdk/db';
import { adAudit, adFindings, adRuns, adScope } from '../schema.js';

export const RETENTION_SEC = 30 * 86_400;
export const TRIAGE = ['new', 'confirmed', 'false_positive', 'public'];
const nowSec = () => Math.floor(Date.now() / 1000);

/** Short random id (12 hex), no crypto API needed. */
export function newId() {
  let s = '';
  for (let i = 0; i < 12; i++) s += Math.floor(Math.random() * 16).toString(16);
  return s;
}

export async function listScope() {
  return (await db.select().from(adScope).all()).map((r) => r.host).sort();
}

export async function addScope(host, by) {
  if (await db.select().from(adScope).where(eq(adScope.host, host)).get()) return;
  await db.insert(adScope).values({ host, addedBy: by, addedAt: nowSec() }).run();
}

export async function removeScope(host) {
  const had = await db.select().from(adScope).where(eq(adScope.host, host)).get();
  await db.delete(adScope).where(eq(adScope.host, host)).run();
  return Boolean(had);
}

export async function audit(actorId, action, target, result) {
  await db.insert(adAudit).values({
    id: newId(), actorId, action, target: target === null ? null : String(target).slice(0, 300), result, createdAt: nowSec(),
  }).run();
}

/** Stores one run and its findings. Findings are written in chunks (SQLite variable limit). */
export async function saveRun(adminId, batch, targetHosts, result, source) {
  const id = newId();
  const now = nowSec();
  await db.insert(adRuns).values({
    id, adminId, label: batch.label.slice(0, 128), targetHosts: targetHosts.join(','), agent: batch.agent,
    rolesJson: JSON.stringify(batch.roles), countsJson: JSON.stringify(result.counts), cellsJson: JSON.stringify(result.cells),
    source, createdAt: now,
  }).run();
  const rows = result.findings.map((f) => ({
    id: newId(), runId: id, adminId, req: f.req, verdict: f.verdict, severity: f.severity, owasp: f.owasp, method: f.method,
    pathTemplate: f.path_template, role: f.role, ownerRole: f.owner_role, evidenceJson: JSON.stringify(f.evidence),
    triage: 'new', createdAt: now,
  }));
  for (let i = 0; i < rows.length; i += 50) await db.insert(adFindings).values(rows.slice(i, i + 50)).run();
  return id;
}

export async function listRuns(adminId, limit = 10) {
  return db.select().from(adRuns).where(eq(adRuns.adminId, adminId)).orderBy(desc(adRuns.createdAt)).limit(limit).all();
}

export async function getRun(adminId, runId) {
  const run = await db.select().from(adRuns).where(eq(adRuns.id, runId)).get();
  return run && run.adminId === adminId ? run : null;
}

/** The same admin's run just before this one, for the retest button. */
export async function previousRun(adminId, run) {
  const runs = await listRuns(adminId, 200);
  return runs
    .filter((r) => r.id !== run.id && (r.createdAt < run.createdAt || (r.createdAt === run.createdAt && r.id < run.id)))
    .sort((x, y) => y.createdAt - x.createdAt || (y.id < x.id ? -1 : 1))[0] ?? null;
}

const SEV = { high: 0, medium: 1 };
export async function listFindings(adminId, runId) {
  const rows = await db.select().from(adFindings).where(eq(adFindings.runId, runId)).all();
  return rows.filter((f) => f.adminId === adminId).sort((a, b) => (SEV[a.severity] ?? 2) - (SEV[b.severity] ?? 2));
}

export async function getFinding(adminId, id) {
  const f = await db.select().from(adFindings).where(eq(adFindings.id, id)).get();
  return f && f.adminId === adminId ? f : null;
}

export async function setTriage(adminId, id, triage) {
  const f = await getFinding(adminId, id);
  if (!f || !TRIAGE.includes(triage)) return false;
  await db.insert(adFindings).values({ ...f, triage }).onConflictDoUpdate({ target: adFindings.id, set: { triage } }).run();
  return true;
}

export async function deleteRun(adminId, runId) {
  if (!(await getRun(adminId, runId))) return false;
  await db.delete(adFindings).where(eq(adFindings.runId, runId)).run();
  await db.delete(adRuns).where(eq(adRuns.id, runId)).run();
  return true;
}

export async function listAudit(actorId, limit = 15, onlyRefusals = false) {
  const rows = await db.select().from(adAudit).where(eq(adAudit.actorId, actorId)).orderBy(desc(adAudit.createdAt)).limit(200).all();
  return rows.filter((r) => !onlyRefusals || r.result !== 'ok').slice(0, limit);
}

export async function digestCounts(now = nowSec()) {
  const rows = await db.select().from(adFindings).where(gt(adFindings.createdAt, now - 86_400)).all();
  const per = new Map();
  for (const f of rows) {
    if (f.triage !== 'new') continue;
    const c = per.get(f.adminId) ?? { adminId: f.adminId, high: 0, medium: 0 };
    c[f.severity === 'high' ? 'high' : 'medium'] += 1;
    per.set(f.adminId, c);
  }
  return [...per.values()];
}

export async function cleanupOld(now = nowSec()) {
  const cutoff = now - RETENTION_SEC;
  await db.delete(adFindings).where(lt(adFindings.createdAt, cutoff)).run();
  await db.delete(adRuns).where(lt(adRuns.createdAt, cutoff)).run();
  await db.delete(adAudit).where(lt(adAudit.createdAt, cutoff)).run();
}

export async function forgetAdmin(userId) {
  await db.delete(adFindings).where(eq(adFindings.adminId, userId)).run();
  await db.delete(adRuns).where(eq(adRuns.adminId, userId)).run();
  await db.delete(adAudit).where(eq(adAudit.actorId, userId)).run();
  await db.delete(adScope).where(eq(adScope.addedBy, userId)).run();
}

import { db, tasks } from 'sdk';
import { desc, eq, lt } from 'sdk/db';
import { asaAuditLogs, asaFindings, asaScopes, asaSnapshots, asaSpecs } from '../schema.js';
import { diffSnapshots, renderMarkdownReport } from './auditor.js';
import { sha256Hex } from './sha256.js';

export const RETENTION_SEC = 30 * 86_400;
export const VALID_STATUSES = new Set(['open', 'confirmed', 'accepted', 'false_positive']);

let seq = 0;
const nowSec = () => Math.floor(Date.now() / 1000);
const nextId = (prefix) => `${prefix}:${String(Date.now()).padStart(15, '0')}:${String(++seq).padStart(6, '0')}`;
const sortSnapshotsDesc = (rows) => rows.sort((a, b) => b.createdAt - a.createdAt || b.id.localeCompare(a.id));

export async function recordAudit(ownerId, actorId, action, target, outcome, detail = '') {
  await db
    .insert(asaAuditLogs)
    .values({
      id: nextId(`log:${ownerId}`),
      ownerId,
      actorId,
      action,
      target: String(target ?? '').slice(0, 200),
      outcome,
      detail: String(detail ?? '').slice(0, 240),
      createdAt: nowSec(),
    })
    .run();
}

export async function listScopes(ownerId) {
  return db.select().from(asaScopes).where(eq(asaScopes.ownerId, ownerId)).orderBy(desc(asaScopes.createdAt)).all();
}

export async function listScopePatterns(ownerId) {
  return (await listScopes(ownerId)).map((r) => r.pattern);
}

export async function upsertScope(ownerId, pattern, note = '') {
  const id = `${ownerId}:${pattern}`;
  const createdAt = nowSec();
  await db
    .insert(asaScopes)
    .values({ id, ownerId, pattern, note, createdAt })
    .onConflictDoUpdate({ target: asaScopes.id, set: { note } })
    .run();
  await recordAudit(ownerId, ownerId, 'scope_add', pattern, 'ok', note);
}

export async function deleteScope(ownerId, pattern) {
  await db.delete(asaScopes).where(eq(asaScopes.id, `${ownerId}:${pattern}`)).run();
  await recordAudit(ownerId, ownerId, 'scope_del', pattern, 'ok');
}

export async function listSpecs(ownerId) {
  return db.select().from(asaSpecs).where(eq(asaSpecs.ownerId, ownerId)).orderBy(desc(asaSpecs.lastRunAt)).all();
}

export async function getSpec(ownerId, name) {
  return db.select().from(asaSpecs).where(eq(asaSpecs.id, `${ownerId}:${name}`)).get();
}

export async function upsertSpec(ownerId, name, sourceUrl, specKind = 'openapi', lastHash = '', lastRunAt = 0) {
  const id = `${ownerId}:${name}`;
  const now = nowSec();
  await db
    .insert(asaSpecs)
    .values({ id, ownerId, name, sourceUrl, specKind, lastHash, lastRunAt, createdAt: now })
    .onConflictDoUpdate({ target: asaSpecs.id, set: { sourceUrl, specKind, lastHash, lastRunAt } })
    .run();
}

export async function deleteSpec(ownerId, name) {
  await db.delete(asaSpecs).where(eq(asaSpecs.id, `${ownerId}:${name}`)).run();
  const snaps = await db.select().from(asaSnapshots).where(eq(asaSnapshots.ownerId, ownerId)).all();
  for (const s of snaps) {
    if (s.specName === name) await db.delete(asaSnapshots).where(eq(asaSnapshots.id, s.id)).run();
  }
  const findings = await db.select().from(asaFindings).where(eq(asaFindings.ownerId, ownerId)).all();
  for (const f of findings) {
    if (f.specName === name) await db.delete(asaFindings).where(eq(asaFindings.id, f.id)).run();
  }
  await recordAudit(ownerId, ownerId, 'spec_del', name, 'ok');
}

export async function persistAudit(ownerId, specName, sourceUrl, result) {
  const now = nowSec();
  const allSnaps = sortSnapshotsDesc(
    (await db.select().from(asaSnapshots).where(eq(asaSnapshots.ownerId, ownerId)).all()).filter((s) => s.specName === specName),
  );
  let prevSummary = null;
  if (allSnaps[0]?.summaryJson) {
    try {
      prevSummary = JSON.parse(allSnaps[0].summaryJson);
    } catch {
      prevSummary = null;
    }
  }
  const diff = prevSummary ? diffSnapshots(prevSummary, result.summary) : null;

  await upsertSpec(ownerId, specName, sourceUrl, result.specKind, result.specHash, now);
  await db
    .insert(asaSnapshots)
    .values({
      id: nextId(`snap:${ownerId}:${specName}`),
      ownerId,
      specName,
      specKind: result.specKind,
      specHash: result.specHash,
      endpointCount: result.summary.endpoints.length,
      summaryJson: JSON.stringify(result.summary),
      createdAt: now,
    })
    .run();

  // Chunked writes (<= 8 rows per batch) to stay well within SQLite variable limits.
  const rows = result.findings.slice(0, 60).map((f) => ({
    id: `${ownerId}:${specName}:${sha256Hex(f.fingerprint).slice(0, 12)}`,
    ownerId,
    specName,
    ruleId: f.ruleId,
    owasp: f.owasp,
    severity: f.severity,
    endpoint: f.endpoint,
    title: f.title,
    detail: f.detail,
    remediation: f.remediation,
    status: 'open',
    fingerprint: f.fingerprint,
    createdAt: now,
    updatedAt: now,
  }));
  for (let i = 0; i < rows.length; i += 8) {
    for (const row of rows.slice(i, i + 8)) {
      await db
        .insert(asaFindings)
        .values(row)
        .onConflictDoUpdate({
          target: asaFindings.id,
          set: { severity: row.severity, title: row.title, detail: row.detail, updatedAt: now },
        })
        .run();
    }
  }

  const shouldAlert = result.summary.counts.critical > 0 || result.summary.counts.high > 0 || Boolean(diff?.hasCriticalDrift);
  if (shouldAlert) {
    await tasks.enqueue('alert', {
      ownerId,
      specName,
      specHash: result.specHash,
      critical: result.summary.counts.critical,
      high: result.summary.counts.high,
      addedUnauthenticated: diff?.addedUnauthenticated ?? [],
      removedAuth: diff?.removedAuth ?? [],
    });
  }
  return { diff, queuedAlert: shouldAlert };
}

export async function listFindings(ownerId, severity = null, limit = 60) {
  const rows = await db.select().from(asaFindings).where(eq(asaFindings.ownerId, ownerId)).orderBy(desc(asaFindings.updatedAt)).limit(limit).all();
  return severity ? rows.filter((r) => r.severity === severity) : rows;
}

export async function updateFindingStatus(ownerId, id, status) {
  const row = await db.select().from(asaFindings).where(eq(asaFindings.id, id)).get();
  if (!row || row.ownerId !== ownerId) return null;
  const updatedAt = nowSec();
  await db
    .insert(asaFindings)
    .values({ ...row, status, updatedAt })
    .onConflictDoUpdate({ target: asaFindings.id, set: { status, updatedAt } })
    .run();
  await recordAudit(ownerId, ownerId, 'finding_triage', id, 'ok', status);
  return { ...row, status };
}

export async function deleteFinding(ownerId, id) {
  const row = await db.select().from(asaFindings).where(eq(asaFindings.id, id)).get();
  if (!row || row.ownerId !== ownerId) return false;
  await db.delete(asaFindings).where(eq(asaFindings.id, id)).run();
  await recordAudit(ownerId, ownerId, 'finding_del', id, 'ok');
  return true;
}

export async function getDiffForSpec(ownerId, specName) {
  const snaps = sortSnapshotsDesc(
    (await db.select().from(asaSnapshots).where(eq(asaSnapshots.ownerId, ownerId)).all()).filter((s) => s.specName === specName),
  );
  if (snaps.length < 2) return null;
  const latest = JSON.parse(snaps[0].summaryJson);
  const previous = JSON.parse(snaps[1].summaryJson);
  return diffSnapshots(previous, latest);
}

export async function buildReportForSpec(ownerId, specName) {
  const snaps = sortSnapshotsDesc(
    (await db.select().from(asaSnapshots).where(eq(asaSnapshots.ownerId, ownerId)).all()).filter((s) => s.specName === specName),
  );
  if (!snaps.length) return null;
  const summary = JSON.parse(snaps[0].summaryJson);
  const findings = (await db.select().from(asaFindings).where(eq(asaFindings.ownerId, ownerId)).all())
    .filter((f) => f.specName === specName);
  const markdown = renderMarkdownReport(specName, snaps[0].specHash, summary, findings);
  await recordAudit(ownerId, ownerId, 'report', specName, 'ok');
  return { specName, specHash: snaps[0].specHash, markdown };
}

export async function listAuditLogs(ownerId, limit = 20) {
  return db.select().from(asaAuditLogs).where(eq(asaAuditLogs.ownerId, ownerId)).orderBy(desc(asaAuditLogs.createdAt)).limit(limit).all();
}

export async function forgetAllOwnerData(userId) {
  await db.delete(asaScopes).where(eq(asaScopes.ownerId, userId)).run();
  await db.delete(asaSpecs).where(eq(asaSpecs.ownerId, userId)).run();
  await db.delete(asaSnapshots).where(eq(asaSnapshots.ownerId, userId)).run();
  await db.delete(asaFindings).where(eq(asaFindings.ownerId, userId)).run();
  await db.delete(asaAuditLogs).where(eq(asaAuditLogs.ownerId, userId)).run();
}

export async function purgeExpiredRecords() {
  const cutoff = nowSec() - RETENTION_SEC;
  await db.delete(asaFindings).where(lt(asaFindings.updatedAt, cutoff)).run();
  await db.delete(asaSnapshots).where(lt(asaSnapshots.createdAt, cutoff)).run();
  await db.delete(asaAuditLogs).where(lt(asaAuditLogs.createdAt, cutoff)).run();
}

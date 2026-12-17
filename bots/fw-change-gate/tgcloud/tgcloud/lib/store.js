import { db, kv, tasks } from 'sdk';
import { asc, desc, eq, lt } from 'sdk/db';
import { ADMIN_KEY, normalizeIds } from './engine/admin.js';
import { UserError } from './engine/validate.js';
import { fcgApprovals, fcgAuditLogs, fcgFindings, fcgRequests, fcgZones, users } from '../schema.js';
import {
  canonicalRuleString,
  evaluateRule,
  generateRollbackSnippets,
  parseRuleSpec,
  renderMarkdownReport,
  sha256Hex,
  validateCidr,
  validateTrust,
  validateZoneName,
} from './linter.js';

const RETENTION_SEC = 30 * 86_400;
let seqCounter = 0;

export const nowSec = () => Math.floor(Date.now() / 1000);

function nextId(prefix, salt) {
  seqCounter += 1;
  return `${prefix}-${sha256Hex(`${nowSec()}:${seqCounter}:${salt}:${Math.random()}`).slice(0, 8).toUpperCase()}`;
}

export async function getAdminIds() {
  return normalizeIds(await kv.get(ADMIN_KEY));
}

export async function appendAudit(actorId, action, requestId, severity, detail) {
  await db.insert(fcgAuditLogs).values({
    id: nextId('AUD', `${actorId}:${action}`),
    actorId,
    action,
    requestId: requestId ?? null,
    severity: severity ?? null,
    detail: String(detail).slice(0, 300),
    createdAt: nowSec(),
  }).run();
}

export async function upsertZone(actorId, nameRaw, cidrRaw, trustRaw) {
  const name = validateZoneName(nameRaw);
  const cidr = validateCidr(cidrRaw);
  const trust = validateTrust(trustRaw);
  const row = { name, cidr, trust, createdBy: actorId, createdAt: nowSec() };
  await db.insert(fcgZones).values(row).onConflictDoUpdate({ target: fcgZones.name, set: row }).run();
  await appendAudit(actorId, 'zone_upsert', null, null, `${name} ${cidr} (${trust})`);
  return row;
}

export async function listZones() {
  return db.select().from(fcgZones).orderBy(asc(fcgZones.name)).all();
}

export async function deleteZone(actorId, nameRaw) {
  const name = validateZoneName(nameRaw);
  const existing = await db.select().from(fcgZones).where(eq(fcgZones.name, name)).get();
  if (!existing) return false;
  await db.delete(fcgZones).where(eq(fcgZones.name, name)).run();
  await appendAudit(actorId, 'zone_delete', null, null, name);
  return true;
}

export async function getZoneMap() {
  const rows = await listZones();
  return new Map(rows.map((z) => [z.name, z]));
}

export async function createChangeRequest(actorId, chatId, rawSpec) {
  const parsed = parseRuleSpec(rawSpec);
  const zones = await getZoneMap();
  const lint = evaluateRule(parsed, zones, { requireZones: true, requireTtl: true });

  if (lint.blocked) {
    await appendAudit(actorId, 'zone_refused', null, 'CRITICAL', `Refused unknown/empty zone pair ${parsed.zoneIn}->${parsed.zoneOut}`);
    throw new UserError(`Fail-closed: zone pair "${parsed.zoneIn} -> ${parsed.zoneOut}" is not in the allow-list.`);
  }

  const now = nowSec();
  const ttlHours = parsed.ttlHours;
  const ruleHash = sha256Hex(canonicalRuleString(parsed)).slice(0, 16);
  const id = nextId('FCG', `${actorId}:${ruleHash}`);

  const row = {
    id,
    requesterId: actorId,
    chatId,
    vendor: parsed.vendor,
    action: parsed.action,
    srcCidr: parsed.srcCidr,
    dstCidr: parsed.dstCidr,
    proto: parsed.proto,
    portSpec: parsed.portSpec,
    zoneIn: parsed.zoneIn,
    zoneOut: parsed.zoneOut,
    wafProtected: parsed.wafProtected ? 1 : 0,
    ttlHours,
    reason: parsed.reason || 'none provided',
    ruleHash,
    riskScore: lint.riskScore,
    severity: lint.severity,
    requiredApprovals: lint.requiredApprovals,
    status: 'pending',
    createdAt: now,
    approvedAt: null,
    expiresAt: null,
    closedAt: null,
  };
  await db.insert(fcgRequests).values(row).run();

  const findingRows = lint.findings.map((f, idx) => ({
    id: `${id}-F${idx}`,
    requestId: id,
    code: f.code,
    severity: f.severity,
    points: f.points,
    message: f.message,
  }));
  for (let i = 0; i < findingRows.length; i += 10) {
    await db.insert(fcgFindings).values(findingRows.slice(i, i + 10)).run();
  }

  await appendAudit(actorId, 'propose', id, lint.severity, `${parsed.action} ${parsed.srcCidr}->${parsed.dstCidr} ${parsed.proto}/${parsed.portSpec} ttl=${ttlHours}h`);

  if (lint.severity === 'HIGH' || lint.severity === 'CRITICAL') {
    await tasks.enqueue('alert', {
      type: 'high_risk',
      requestId: id,
      severity: lint.severity,
      summary: `${parsed.action.toUpperCase()} ${parsed.srcCidr} -> ${parsed.dstCidr} (${parsed.proto}/${parsed.portSpec}) score ${lint.riskScore}/100`,
    });
  }

  return { id, lint, ruleHash, request: row };
}

export async function getRequestById(requestId) {
  const id = String(requestId ?? '').trim().toUpperCase();
  if (!/^FCG-[A-F0-9]{8}$/.test(id)) return null;
  return db.select().from(fcgRequests).where(eq(fcgRequests.id, id)).get();
}

export async function decideChangeRequest(adminId, requestId, decision, note = '') {
  const req = await getRequestById(requestId);
  if (!req) throw new UserError(`Request ${requestId} not found.`);
  if (req.status !== 'pending') throw new UserError(`Request ${req.id} is already ${req.status}.`);

  const now = nowSec();
  if (decision === 'reject') {
    await db.insert(fcgApprovals).values({
      id: nextId('APR', `${req.id}:${adminId}`),
      requestId: req.id,
      adminId,
      decision: 'reject',
      note: String(note).slice(0, 120),
      createdAt: now,
    }).run();
    const updated = { ...req, status: 'rejected', closedAt: now };
    await db.insert(fcgRequests).values(updated).onConflictDoUpdate({ target: fcgRequests.id, set: { status: 'rejected', closedAt: now } }).run();
    await appendAudit(adminId, 'reject', req.id, req.severity, note || 'Rejected by admin');
    return { status: 'rejected', approvals: 0, required: req.requiredApprovals, singleAdminOverride: false };
  }

  const existing = await db.select().from(fcgApprovals).where(eq(fcgApprovals.requestId, req.id)).all();
  const priorApprovers = new Set(existing.filter((e) => e.decision === 'approve').map((e) => e.adminId));
  if (priorApprovers.has(adminId)) {
    throw new UserError(`Admin ${adminId} already approved ${req.id}.`);
  }

  const admins = await getAdminIds();
  const multiAdmin = admins.length >= 2;
  if (req.requiredApprovals >= 2 && multiAdmin && req.requesterId === adminId) {
    await appendAudit(adminId, 'four_eyes_blocked', req.id, req.severity, 'Self-approval blocked by four-eyes policy');
    throw new UserError('Four-eyes policy: requester cannot self-approve a HIGH/CRITICAL change.');
  }

  await db.insert(fcgApprovals).values({
    id: nextId('APR', `${req.id}:${adminId}`),
    requestId: req.id,
    adminId,
    decision: 'approve',
    note: String(note).slice(0, 120),
    createdAt: now,
  }).run();

  const totalApprovals = priorApprovers.size + 1;
  const singleAdminOverride = req.requiredApprovals >= 2 && !multiAdmin;
  if (singleAdminOverride || totalApprovals >= req.requiredApprovals) {
    const expiresAt = now + req.ttlHours * 3600;
    const patch = { status: 'active', approvedAt: now, expiresAt };
    await db.insert(fcgRequests).values({ ...req, ...patch }).onConflictDoUpdate({ target: fcgRequests.id, set: patch }).run();
    await appendAudit(adminId, singleAdminOverride ? 'approve_single_override' : 'approve_active', req.id, req.severity, `Activated (${req.ttlHours}h TTL)`);
    return { status: 'active', approvals: totalApprovals, required: req.requiredApprovals, singleAdminOverride };
  }

  await appendAudit(adminId, 'approve_partial', req.id, req.severity, `Approval ${totalApprovals}/${req.requiredApprovals}`);
  return { status: 'pending', approvals: totalApprovals, required: req.requiredApprovals, singleAdminOverride: false };
}

export async function revokeChangeRequest(adminId, requestId, reason = 'Emergency revoke') {
  const req = await getRequestById(requestId);
  if (!req) throw new UserError(`Request ${requestId} not found.`);
  if (req.status !== 'active' && req.status !== 'expired') {
    throw new UserError(`Request ${req.id} cannot be revoked from "${req.status}".`);
  }
  const now = nowSec();
  await db.insert(fcgRequests).values({ ...req, status: 'revoked', closedAt: now }).onConflictDoUpdate({ target: fcgRequests.id, set: { status: 'revoked', closedAt: now } }).run();
  await appendAudit(adminId, 'revoke', req.id, req.severity, reason);
  const snippets = generateRollbackSnippets(req);
  await tasks.enqueue('alert', {
    type: 'revoked',
    requestId: req.id,
    severity: req.severity,
    summary: `Revoked by admin ${adminId}: ${req.action.toUpperCase()} ${req.srcCidr} -> ${req.dstCidr} (${req.proto}/${req.portSpec})`,
    ufwRollback: snippets.ufw,
  });
  return { id: req.id, ufw: snippets.ufw };
}

export async function listRequests(statuses, limit = 15) {
  const all = await db.select().from(fcgRequests).orderBy(desc(fcgRequests.createdAt)).all();
  return all.filter((r) => statuses.includes(r.status)).slice(0, limit);
}

export async function listExpiringSoon(windowSec = 4 * 3600) {
  const cutoff = nowSec() + windowSec;
  const all = await db.select().from(fcgRequests).orderBy(asc(fcgRequests.expiresAt)).all();
  return all.filter((r) => (r.status === 'active' && r.expiresAt !== null && r.expiresAt <= cutoff) || r.status === 'expired').slice(0, 20);
}

export async function buildReport(requestId) {
  const req = await getRequestById(requestId);
  if (!req) throw new UserError(`Request ${requestId} not found.`);
  const findings = await db.select().from(fcgFindings).where(eq(fcgFindings.requestId, req.id)).all();
  const approvals = await db.select().from(fcgApprovals).where(eq(fcgApprovals.requestId, req.id)).all();
  const snippets = generateRollbackSnippets(req);
  const markdown = renderMarkdownReport(req, findings, approvals);
  return { request: req, markdown, snippets };
}

export async function listAuditLogs(limit = 15) {
  return db.select().from(fcgAuditLogs).orderBy(desc(fcgAuditLogs.createdAt)).limit(limit).all();
}

export async function runTtlSweepTask() {
  const now = nowSec();
  const activeRows = await db.select().from(fcgRequests).where(eq(fcgRequests.status, 'active')).all();
  let queuedCount = 0;

  for (const req of activeRows) {
    if (req.expiresAt !== null && req.expiresAt <= now) {
      await db.insert(fcgRequests).values({ ...req, status: 'expired' }).onConflictDoUpdate({ target: fcgRequests.id, set: { status: 'expired' } }).run();
      await appendAudit(0, 'ttl_expired', req.id, req.severity, `TTL expired (${req.ttlHours}h)`);
      if (queuedCount < 8) {
        const snippets = generateRollbackSnippets(req);
        await tasks.enqueue('alert', {
          type: 'expired',
          requestId: req.id,
          severity: req.severity,
          summary: `TTL expired (${req.ttlHours}h): ${req.action.toUpperCase()} ${req.srcCidr} -> ${req.dstCidr} (${req.proto}/${req.portSpec})`,
          ufwRollback: snippets.ufw,
        });
        queuedCount += 1;
      }
    } else if (req.expiresAt !== null && req.expiresAt <= now + 2 * 3600 && queuedCount < 8) {
      const mins = Math.max(1, Math.round((req.expiresAt - now) / 60));
      await tasks.enqueue('alert', {
        type: 'expiring_soon',
        requestId: req.id,
        severity: req.severity,
        summary: `Rule expires in ~${mins} min: ${req.action.toUpperCase()} ${req.srcCidr} -> ${req.dstCidr} (${req.proto}/${req.portSpec})`,
      });
      queuedCount += 1;
    }
  }

  const cutoff = now - RETENTION_SEC;
  const allReqs = await db.select().from(fcgRequests).all();
  for (const r of allReqs) {
    if (['rejected', 'revoked', 'expired'].includes(r.status) && r.createdAt < cutoff) {
      await db.delete(fcgFindings).where(eq(fcgFindings.requestId, r.id)).run();
      await db.delete(fcgApprovals).where(eq(fcgApprovals.requestId, r.id)).run();
      await db.delete(fcgRequests).where(eq(fcgRequests.id, r.id)).run();
    }
  }
  await db.delete(fcgAuditLogs).where(lt(fcgAuditLogs.createdAt, cutoff)).run();
}

export async function forgetAllUserData(userId) {
  const allReqs = await db.select().from(fcgRequests).all();
  for (const r of allReqs) {
    if (r.requesterId === userId || r.chatId === userId) {
      await db.delete(fcgFindings).where(eq(fcgFindings.requestId, r.id)).run();
      await db.delete(fcgApprovals).where(eq(fcgApprovals.requestId, r.id)).run();
      await db.delete(fcgAuditLogs).where(eq(fcgAuditLogs.requestId, r.id)).run();
      await db.delete(fcgRequests).where(eq(fcgRequests.id, r.id)).run();
    }
  }
  await db.delete(fcgApprovals).where(eq(fcgApprovals.adminId, userId)).run();
  await db.delete(fcgZones).where(eq(fcgZones.createdBy, userId)).run();
  await db.delete(fcgAuditLogs).where(eq(fcgAuditLogs.actorId, userId)).run();
  await db.delete(users).where(eq(users.userId, userId)).run();
}

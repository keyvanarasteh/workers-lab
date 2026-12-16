import { db, tasks } from 'sdk';
import { asc, desc, eq } from 'sdk/db';
import { allowlist, audit, bans, reports, servers } from '../schema.js';
import { escapeHtml } from './engine/format.js';
import { UserError } from './engine/validate.js';
import { DEFAULT_TTL_SEC, formatDuration, normalizeTarget, targetsOverlap, validateJail, validateServerName } from './net.js';

let seq = 0;
export const nowSec = () => Math.floor(Date.now() / 1000);
const nextId = (now) => `${now}-${++seq}`;

export async function recordAudit(actorId, action, target, now = nowSec()) {
  await db.insert(audit).values({ id: nextId(now), actorId, action, target, createdAt: now }).run();
}

export async function isAllowlisted(target) {
  const rows = await db.select().from(allowlist).all();
  return rows.some((r) => targetsOverlap(target, r.cidr));
}

export async function applyBan({ target, ttlSec = DEFAULT_TTL_SEC, reason = 'manual ban', actorId = 0, now = nowSec() }) {
  const norm = normalizeTarget(target, { allowCidr: true, forBan: true });
  if (await isAllowlisted(norm.target)) {
    throw new UserError(`${norm.target} overlaps a protected allow-list range and cannot be banned.`);
  }
  const expiresAt = now + ttlSec;
  const cleanReason = String(reason || 'manual ban').trim().slice(0, 160);
  await db
    .insert(bans)
    .values({ target: norm.target, reason: cleanReason, createdBy: actorId, createdAt: now, expiresAt })
    .onConflictDoUpdate({ target: bans.target, set: { reason: cleanReason, createdBy: actorId, createdAt: now, expiresAt } })
    .run();

  const matchingReports = await db.select().from(reports).where(eq(reports.ip, norm.target)).all();
  for (const r of matchingReports) {
    if (r.status === 'pending') {
      await db.insert(reports).values({ ...r, status: 'banned' }).onConflictDoUpdate({ target: reports.id, set: { status: 'banned' } }).run();
    }
  }
  await recordAudit(actorId, 'ban', norm.target, now);
  return { target: norm.target, expiresAt };
}

export async function removeBan({ target, actorId = 0, now = nowSec() }) {
  const norm = normalizeTarget(target, { allowCidr: true, forBan: false });
  const existing = await db.select().from(bans).where(eq(bans.target, norm.target)).get();
  if (!existing) return { target: norm.target, removed: false };
  await db.delete(bans).where(eq(bans.target, norm.target)).run();
  await recordAudit(actorId, 'unban', norm.target, now);
  return { target: norm.target, removed: true };
}

export async function addAllowlist({ cidr, note = '', actorId = 0, now = nowSec() }) {
  const norm = normalizeTarget(cidr, { allowCidr: true, forBan: false });
  const cleanNote = String(note).trim().slice(0, 120);
  await db
    .insert(allowlist)
    .values({ cidr: norm.cidr, note: cleanNote, createdBy: actorId, createdAt: now })
    .onConflictDoUpdate({ target: allowlist.cidr, set: { note: cleanNote, createdBy: actorId, createdAt: now } })
    .run();

  const active = await db.select().from(bans).all();
  let removed = 0;
  for (const b of active) {
    if (targetsOverlap(b.target, norm.cidr)) {
      await db.delete(bans).where(eq(bans.target, b.target)).run();
      removed += 1;
    }
  }
  const relatedReports = await db.select().from(reports).all();
  for (const r of relatedReports) {
    if (r.status === 'pending' && targetsOverlap(r.ip, norm.cidr)) {
      await db.insert(reports).values({ ...r, status: 'allowed' }).onConflictDoUpdate({ target: reports.id, set: { status: 'allowed' } }).run();
    }
  }
  await recordAudit(actorId, 'allow_add', norm.cidr, now);
  return { cidr: norm.cidr, deactivatedBans: removed };
}

export async function removeAllowlist({ cidr, actorId = 0, now = nowSec() }) {
  const norm = normalizeTarget(cidr, { allowCidr: true, forBan: false });
  const existing = await db.select().from(allowlist).where(eq(allowlist.cidr, norm.cidr)).get();
  if (!existing) return { cidr: norm.cidr, removed: false };
  await db.delete(allowlist).where(eq(allowlist.cidr, norm.cidr)).run();
  await recordAudit(actorId, 'allow_del', norm.cidr, now);
  return { cidr: norm.cidr, removed: true };
}

export async function ignoreIp({ ip, actorId = 0, now = nowSec() }) {
  const norm = normalizeTarget(ip, { allowCidr: false, forBan: true });
  const rows = await db.select().from(reports).where(eq(reports.ip, norm.target)).all();
  for (const r of rows) {
    await db.insert(reports).values({ ...r, status: 'ignored' }).onConflictDoUpdate({ target: reports.id, set: { status: 'ignored' } }).run();
  }
  await recordAudit(actorId, 'ignore', norm.target, now);
  return { ip: norm.target };
}

export async function recordReport({ serverName, rawIp, rawJail = 'sshd', actorId = 0, now = nowSec() }) {
  const server = validateServerName(serverName);
  const norm = normalizeTarget(rawIp, { allowCidr: false, forBan: true });
  const jail = validateJail(rawJail);

  const srv = await db.select().from(servers).where(eq(servers.name, server)).get();
  if (!srv) throw new UserError(`Server ${server} was not found. Register it with /agent_add ${server}.`);
  if (await isAllowlisted(norm.target)) return { server, ip: norm.target, jail, ignored: 'allowlisted', correlated: false };

  await db.insert(servers).values({ ...srv, lastSeenAt: now }).onConflictDoUpdate({ target: servers.name, set: { lastSeenAt: now } }).run();
  await db
    .insert(reports)
    .values({ id: nextId(now), server, ip: norm.target, jail, status: 'pending', reportedBy: actorId, createdAt: now })
    .run();
  await recordAudit(actorId, 'report', norm.target, now);

  const dayAgo = now - 86_400;
  const ipReports = await db.select().from(reports).where(eq(reports.ip, norm.target)).all();
  const recentPending = ipReports.filter((r) => r.createdAt >= dayAgo && r.status === 'pending');
  const distinctServers = [...new Set(recentPending.map((r) => r.server))].sort();
  const activeBan = await db.select().from(bans).where(eq(bans.target, norm.target)).get();
  const alreadyBanned = Boolean(activeBan && activeBan.expiresAt > now);

  let correlated = false;
  if (!alreadyBanned && distinctServers.length >= 2) {
    correlated = true;
    await tasks.enqueue('alertAdmins', {
      ip: norm.target,
      servers: distinctServers,
      hits: recentPending.length,
    });
  }
  return { server, ip: norm.target, jail, correlated, servers: distinctServers, hits: recentPending.length };
}

export async function getActiveBans(now = nowSec()) {
  const all = await db.select().from(bans).orderBy(asc(bans.expiresAt)).all();
  return all.filter((b) => b.expiresAt > now);
}

export async function getPendingCandidates(now = nowSec()) {
  const dayAgo = now - 86_400;
  const all = await db.select().from(reports).where(eq(reports.status, 'pending')).orderBy(desc(reports.createdAt)).all();
  const byIp = new Map();
  for (const r of all) {
    if (r.createdAt < dayAgo) continue;
    const item = byIp.get(r.ip) ?? { ip: r.ip, servers: new Set(), hits: 0, updatedAt: r.createdAt };
    item.servers.add(r.server);
    item.hits += 1;
    if (r.createdAt > item.updatedAt) item.updatedAt = r.createdAt;
    byIp.set(r.ip, item);
  }
  return [...byIp.values()].map((c) => ({
    ip: c.ip,
    servers: [...c.servers].sort(),
    hits: c.hits,
    updatedAt: c.updatedAt,
  }));
}

export async function buildDigestHtml(now = nowSec()) {
  const dayAgo = now - 86_400;
  const [srvRows, activeBans, repRows] = await Promise.all([
    db.select().from(servers).all(),
    getActiveBans(now),
    db.select().from(reports).all(),
  ]);
  const recent = repRows.filter((r) => r.createdAt >= dayAgo);
  const pending = new Set(recent.filter((r) => r.status === 'pending').map((r) => r.ip));

  const lines = [
    '<b>🛡 Fleet Shield (Serverless) — 24h Digest</b>',
    `Servers: <b>${srvRows.length}</b> · Active bans: <b>${activeBans.length}</b> · Reports (24h): <b>${recent.length}</b> · Pending IPs: <b>${pending.size}</b>`,
  ];
  if (activeBans.length) {
    lines.push('', '<b>Active Bans:</b>');
    for (const b of activeBans.slice(0, 5)) {
      lines.push(`• <code>${escapeHtml(b.target)}</code> (${escapeHtml(formatDuration(b.expiresAt - now))} left)`);
    }
  }
  return lines.join('\n');
}

export async function forgetUser(userId) {
  await db.delete(reports).where(eq(reports.reportedBy, userId)).run();
  const [srvRows, banRows, alwRows, audRows] = await Promise.all([
    db.select().from(servers).where(eq(servers.createdBy, userId)).all(),
    db.select().from(bans).where(eq(bans.createdBy, userId)).all(),
    db.select().from(allowlist).where(eq(allowlist.createdBy, userId)).all(),
    db.select().from(audit).where(eq(audit.actorId, userId)).all(),
  ]);
  for (const s of srvRows) await db.insert(servers).values({ ...s, createdBy: 0 }).onConflictDoUpdate({ target: servers.name, set: { createdBy: 0 } }).run();
  for (const b of banRows) await db.insert(bans).values({ ...b, createdBy: 0 }).onConflictDoUpdate({ target: bans.target, set: { createdBy: 0 } }).run();
  for (const a of alwRows) await db.insert(allowlist).values({ ...a, createdBy: 0 }).onConflictDoUpdate({ target: allowlist.cidr, set: { createdBy: 0 } }).run();
  for (const l of audRows) await db.insert(audit).values({ ...l, actorId: 0 }).onConflictDoUpdate({ target: audit.id, set: { actorId: 0 } }).run();
}

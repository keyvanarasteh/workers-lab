import { db } from 'sdk';
import { desc, eq, gt, lt } from 'sdk/db';
import {
  dohAlerts,
  dohAuditLogs,
  dohQueryLogs,
  dohRules,
  dohSettings,
  users,
} from '../schema.js';
import { normalizeDomain } from './policy.js';

export const nowSec = () => Math.floor(Date.now() / 1000);

/** Pure JS 64-bit FNV-1a opaque hash (16 hex chars); no crypto/Buffer globals needed. */
export function hashProfile(raw) {
  const s = String(raw ?? '');
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= c + i;
    h2 = Math.imul(h2, 0x01000193);
  }
  const hex1 = (h1 >>> 0).toString(16).padStart(8, '0');
  const hex2 = (h2 >>> 0).toString(16).padStart(8, '0');
  return `${hex1}${hex2}`;
}

async function nextId(tableRef, idCol) {
  const last = await db.select().from(tableRef).orderBy(desc(idCol)).limit(1).get();
  return (last?.id ?? 0) + 1;
}

export async function ensureDefaultSettings() {
  const existing = await db.select().from(dohSettings).all();
  const keys = new Set(existing.map((r) => r.key));
  const now = nowSec();
  if (!keys.has('firewall_mode')) {
    await db
      .insert(dohSettings)
      .values({ key: 'firewall_mode', value: 'normal', updatedBy: null, updatedAt: now })
      .onConflictDoUpdate({ target: dohSettings.key, set: { value: 'normal' } })
      .run();
  }
  if (!keys.has('sinkhole_mode')) {
    await db
      .insert(dohSettings)
      .values({ key: 'sinkhole_mode', value: 'zero_ip', updatedBy: null, updatedAt: now })
      .onConflictDoUpdate({ target: dohSettings.key, set: { value: 'zero_ip' } })
      .run();
  }
}

export async function getSettings() {
  const rows = await db.select().from(dohSettings).all();
  let mode = 'normal';
  let sinkholeMode = 'zero_ip';
  for (const r of rows) {
    if (r.key === 'firewall_mode' && (r.value === 'normal' || r.value === 'strict' || r.value === 'lockdown')) {
      mode = r.value;
    }
    if (r.key === 'sinkhole_mode' && (r.value === 'zero_ip' || r.value === 'nxdomain')) {
      sinkholeMode = r.value;
    }
  }
  return { mode, sinkholeMode };
}

export async function setSetting(key, value, actorId) {
  const now = nowSec();
  await db
    .insert(dohSettings)
    .values({ key, value, updatedBy: actorId, updatedAt: now })
    .onConflictDoUpdate({
      target: dohSettings.key,
      set: { value, updatedBy: actorId, updatedAt: now },
    })
    .run();
}

export async function upsertRule({
  domain,
  action,
  category = 'custom',
  matchSubdomains = true,
  createdBy = null,
}) {
  const clean = normalizeDomain(domain);
  if (!clean) throw new Error(`Invalid domain: ${domain}`);
  const cleanCategory = String(category ?? 'custom').trim().slice(0, 40) || 'custom';
  const row = {
    domain: clean,
    action,
    category: cleanCategory,
    matchSubdomains: matchSubdomains ? 1 : 0,
    createdBy,
    createdAt: nowSec(),
  };
  await db
    .insert(dohRules)
    .values(row)
    .onConflictDoUpdate({
      target: dohRules.domain,
      set: {
        action: row.action,
        category: row.category,
        matchSubdomains: row.matchSubdomains,
        createdBy: row.createdBy,
        createdAt: row.createdAt,
      },
    })
    .run();
  return clean;
}

/** Inserts feed block rules without overwriting existing manual allow or custom rules. */
export async function upsertFeedRules(domains, category) {
  const cleanCategory = String(category ?? 'feed').trim().slice(0, 40) || 'feed';
  const existingRows = await db.select().from(dohRules).all();
  const existing = new Set(existingRows.map((r) => r.domain));

  const now = nowSec();
  const toInsert = [];
  for (const raw of domains) {
    const clean = normalizeDomain(raw);
    if (!clean || existing.has(clean)) continue;
    existing.add(clean);
    toInsert.push({
      domain: clean,
      action: 'block',
      category: cleanCategory,
      matchSubdomains: 1,
      createdBy: null,
      createdAt: now,
    });
  }

  const CHUNK_SIZE = 25;
  for (let i = 0; i < toInsert.length; i += CHUNK_SIZE) {
    await db.insert(dohRules).values(toInsert.slice(i, i + CHUNK_SIZE)).run();
  }
  return toInsert.length;
}

export async function deleteRule(rawDomain) {
  const clean = normalizeDomain(rawDomain);
  if (!clean) return false;
  const hit = await db.select().from(dohRules).where(eq(dohRules.domain, clean)).get();
  if (!hit) return false;
  await db.delete(dohRules).where(eq(dohRules.domain, clean)).run();
  return true;
}

export async function listRules({ page = 0, size = 10 } = {}) {
  const all = await db.select().from(dohRules).orderBy(desc(dohRules.createdAt)).all();
  const p = Math.max(0, Math.floor(page));
  const offset = p * size;
  const rows = all.slice(offset, offset + size);
  return {
    page: p,
    size,
    total: all.length,
    rows,
    hasMore: offset + size < all.length,
  };
}

export async function countRules() {
  const all = await db.select().from(dohRules).all();
  let blocked = 0;
  let allowed = 0;
  for (const r of all) {
    if (r.action === 'allow') allowed += 1;
    else blocked += 1;
  }
  return { total: all.length, blocked, allowed };
}

export async function loadPolicySnapshot() {
  const [settings, rows] = await Promise.all([
    getSettings(),
    db.select().from(dohRules).all(),
  ]);
  return {
    mode: settings.mode,
    sinkholeMode: settings.sinkholeMode,
    rules: rows.map((r) => ({
      domain: r.domain,
      action: r.action,
      category: r.category,
      matchSubdomains: Boolean(r.matchSubdomains),
    })),
  };
}

export async function recordQueryLog({
  domain,
  qtype = 'A',
  decision,
  matchedRule = null,
  category = null,
  profileHash,
}) {
  const id = await nextId(dohQueryLogs, dohQueryLogs.id);
  await db
    .insert(dohQueryLogs)
    .values({
      id,
      domain,
      qtype,
      decision,
      matchedRule,
      category,
      profileHash,
      createdAt: nowSec(),
    })
    .run();
}

export async function getStats(windowHours = 24) {
  const since = nowSec() - windowHours * 3_600;
  const rows = await db
    .select()
    .from(dohQueryLogs)
    .where(gt(dohQueryLogs.createdAt, since - 1))
    .all();

  let allowed = 0;
  let blocked = 0;
  const counts = new Map();
  for (const row of rows) {
    if (row.decision === 'ALLOW') {
      allowed += 1;
    } else {
      blocked += 1;
      counts.set(row.domain, (counts.get(row.domain) ?? 0) + 1);
    }
  }

  const topBlocked = [...counts.entries()]
    .map(([domain, hits]) => ({ domain, hits }))
    .sort((a, b) => b.hits - a.hits || a.domain.localeCompare(b.domain))
    .slice(0, 5);

  return {
    total: rows.length,
    allowed,
    blocked,
    blockRatio: rows.length > 0 ? blocked / rows.length : 0,
    topBlocked,
  };
}

export async function recordAudit({ actorId, action, target, detail = null }) {
  const id = await nextId(dohAuditLogs, dohAuditLogs.id);
  await db
    .insert(dohAuditLogs)
    .values({
      id,
      actorId,
      action,
      target,
      detail,
      createdAt: nowSec(),
    })
    .run();
}

export async function listRecentAudits(limit = 10) {
  return db.select().from(dohAuditLogs).orderBy(desc(dohAuditLogs.id)).limit(limit).all();
}

export async function createAlert({ domain, category }) {
  const id = await nextId(dohAlerts, dohAlerts.id);
  await db
    .insert(dohAlerts)
    .values({
      id,
      domain,
      category,
      status: 'open',
      createdAt: nowSec(),
    })
    .run();
  return id;
}

export async function getAlertById(id) {
  return db.select().from(dohAlerts).where(eq(dohAlerts.id, id)).get();
}

export async function updateAlertStatus(id, status) {
  const row = await getAlertById(id);
  if (!row) return false;
  await db
    .insert(dohAlerts)
    .values({ ...row, status })
    .onConflictDoUpdate({ target: dohAlerts.id, set: { status } })
    .run();
  return true;
}

export async function listOpenAlerts(limit = 10) {
  return db
    .select()
    .from(dohAlerts)
    .where(eq(dohAlerts.status, 'open'))
    .orderBy(desc(dohAlerts.id))
    .limit(limit)
    .all();
}

export async function forgetUser(userId) {
  await db.delete(users).where(eq(users.userId, userId)).run();
  await db.delete(dohRules).where(eq(dohRules.createdBy, userId)).run();
  await db.delete(dohAuditLogs).where(eq(dohAuditLogs.actorId, userId)).run();
  const settingRows = await db.select().from(dohSettings).all();
  for (const row of settingRows) {
    if (row.updatedBy === userId) {
      await db
        .insert(dohSettings)
        .values({ ...row, updatedBy: null })
        .onConflictDoUpdate({ target: dohSettings.key, set: { updatedBy: null } })
        .run();
    }
  }
}

export async function cleanupOldLogs(retentionDays = 14) {
  const now = nowSec();
  const cutoff = now - retentionDays * 86_400;
  await db.delete(dohQueryLogs).where(lt(dohQueryLogs.createdAt, cutoff)).run();

  const staleAlerts = await db
    .select()
    .from(dohAlerts)
    .where(lt(dohAlerts.createdAt, cutoff))
    .all();
  for (const alert of staleAlerts) {
    if (alert.status !== 'open') {
      await db.delete(dohAlerts).where(eq(dohAlerts.id, alert.id)).run();
    }
  }

  await db.delete(users).where(lt(users.seenAt, now - 180 * 86_400)).run();
}

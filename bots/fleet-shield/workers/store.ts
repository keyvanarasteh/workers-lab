import { UserError, escapeHtml, log, nowSec, sha256Hex } from '@workers-lab/engine';
import { formatDuration, normalizeTarget, targetsOverlap } from './net';

export const BLOCKLIST_KV_KEY = 'fs:blocklist';

export interface BlocklistSnapshot {
  etag: string;
  updatedAt: number;
  targets: string[];
}

export interface ActiveBanRow {
  target: string;
  reason: string;
  source: string;
  created_by: number;
  created_at: number;
  expires_at: number;
}

export interface AllowRow {
  cidr: string;
  note: string;
  created_by: number;
  created_at: number;
}

export async function recordAudit(
  db: D1Database,
  actorId: number,
  action: string,
  target: string,
  detail = '',
  now = nowSec(),
): Promise<void> {
  await db
    .prepare('INSERT INTO fs_audit_log (actor_id, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?)')
    .bind(actorId, action, target, detail.slice(0, 200), now)
    .run();
}

/**
 * Rebuilds the cached blocklist snapshot in KV from active, unexpired D1 bans.
 * Refused KV writes (e.g. daily 1,000-write cap) are logged and never crash the caller.
 */
export async function rebuildBlocklistSnapshot(
  db: D1Database,
  cache: KVNamespace,
  now = nowSec(),
): Promise<BlocklistSnapshot> {
  const { results } = await db
    .prepare('SELECT target FROM fs_bans WHERE active = 1 AND expires_at > ? ORDER BY target ASC')
    .bind(now)
    .all<{ target: string }>();
  const targets = results.map((r) => r.target);
  const etag = (await sha256Hex(targets.join('\n'))).slice(0, 16);
  const snap: BlocklistSnapshot = { etag, updatedAt: now, targets };
  try {
    await cache.put(BLOCKLIST_KV_KEY, JSON.stringify(snap));
  } catch (err) {
    log('warn', 'fleet-shield kv put refused', { key: BLOCKLIST_KV_KEY, error: String(err) });
  }
  return snap;
}

export async function getBlocklistSnapshot(
  db: D1Database,
  cache: KVNamespace,
  now = nowSec(),
): Promise<BlocklistSnapshot> {
  try {
    const raw = await cache.get(BLOCKLIST_KV_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<BlocklistSnapshot>;
      if (typeof parsed.etag === 'string' && Array.isArray(parsed.targets)) {
        return {
          etag: parsed.etag,
          updatedAt: typeof parsed.updatedAt === 'number' ? parsed.updatedAt : now,
          targets: parsed.targets.map(String),
        };
      }
    }
  } catch (err) {
    log('warn', 'fleet-shield kv get failed', { error: String(err) });
  }
  return rebuildBlocklistSnapshot(db, cache, now);
}

export async function listAllowlist(db: D1Database): Promise<AllowRow[]> {
  const { results } = await db
    .prepare('SELECT cidr, note, created_by, created_at FROM fs_allowlist ORDER BY created_at DESC')
    .all<AllowRow>();
  return results;
}

export async function isAllowlisted(db: D1Database, target: string): Promise<boolean> {
  const rows = await listAllowlist(db);
  return rows.some((r) => targetsOverlap(target, r.cidr));
}

export async function applyBan(
  db: D1Database,
  cache: KVNamespace,
  opts: {
    target: string;
    ttlSec: number;
    reason: string;
    source: string;
    actorId: number;
    now?: number;
  },
): Promise<{ target: string; expiresAt: number }> {
  const now = opts.now ?? nowSec();
  const norm = normalizeTarget(opts.target, { allowCidr: true, forBan: true });
  if (await isAllowlisted(db, norm.target)) {
    throw new UserError(`${norm.target} overlaps a protected allow-list range and cannot be banned.`);
  }
  const expiresAt = now + opts.ttlSec;
  const reason = (opts.reason.trim() || 'manual').slice(0, 160);
  await db
    .prepare(
      'INSERT INTO fs_bans (target, reason, source, created_by, created_at, expires_at, active) ' +
        'VALUES (?, ?, ?, ?, ?, ?, 1) ' +
        'ON CONFLICT(target) DO UPDATE SET reason = excluded.reason, source = excluded.source, ' +
        'created_by = excluded.created_by, created_at = excluded.created_at, expires_at = excluded.expires_at, active = 1',
    )
    .bind(norm.target, reason, opts.source, opts.actorId, now, expiresAt)
    .run();
  await recordAudit(db, opts.actorId, 'ban', norm.target, `${opts.ttlSec}s ${reason}`, now);
  await rebuildBlocklistSnapshot(db, cache, now);
  return { target: norm.target, expiresAt };
}

export async function removeBan(
  db: D1Database,
  cache: KVNamespace,
  opts: { target: string; actorId: number; now?: number },
): Promise<{ target: string; removed: boolean }> {
  const now = opts.now ?? nowSec();
  const norm = normalizeTarget(opts.target, { allowCidr: true, forBan: false });
  const res = await db
    .prepare('UPDATE fs_bans SET active = 0 WHERE target = ? AND active = 1')
    .bind(norm.target)
    .run();
  const removed = (res.meta.changes ?? 0) > 0;
  if (removed) {
    await recordAudit(db, opts.actorId, 'unban', norm.target, '', now);
    await rebuildBlocklistSnapshot(db, cache, now);
  }
  return { target: norm.target, removed };
}

export async function addAllowlist(
  db: D1Database,
  cache: KVNamespace,
  opts: { cidr: string; note?: string; actorId: number; now?: number },
): Promise<{ cidr: string; deactivatedBans: number }> {
  const now = opts.now ?? nowSec();
  const norm = normalizeTarget(opts.cidr, { allowCidr: true, forBan: false });
  const note = (opts.note ?? '').trim().slice(0, 120);
  await db
    .prepare(
      'INSERT INTO fs_allowlist (cidr, note, created_by, created_at) VALUES (?, ?, ?, ?) ' +
        'ON CONFLICT(cidr) DO UPDATE SET note = excluded.note, created_by = excluded.created_by, created_at = excluded.created_at',
    )
    .bind(norm.cidr, note, opts.actorId, now)
    .run();

  const { results: activeBans } = await db
    .prepare('SELECT target FROM fs_bans WHERE active = 1')
    .all<{ target: string }>();
  let deactivatedBans = 0;
  for (const b of activeBans) {
    if (targetsOverlap(b.target, norm.cidr)) {
      const r = await db.prepare('UPDATE fs_bans SET active = 0 WHERE target = ? AND active = 1').bind(b.target).run();
      deactivatedBans += r.meta.changes ?? 0;
    }
  }
  await recordAudit(db, opts.actorId, 'allow_add', norm.cidr, note, now);
  if (deactivatedBans > 0) await rebuildBlocklistSnapshot(db, cache, now);
  return { cidr: norm.cidr, deactivatedBans };
}

export async function removeAllowlist(
  db: D1Database,
  opts: { cidr: string; actorId: number; now?: number },
): Promise<{ cidr: string; removed: boolean }> {
  const now = opts.now ?? nowSec();
  const norm = normalizeTarget(opts.cidr, { allowCidr: true, forBan: false });
  const res = await db.prepare('DELETE FROM fs_allowlist WHERE cidr = ?').bind(norm.cidr).run();
  const removed = (res.meta.changes ?? 0) > 0;
  if (removed) await recordAudit(db, opts.actorId, 'allow_del', norm.cidr, '', now);
  return { cidr: norm.cidr, removed };
}

/** Expires bans whose TTL has passed and refreshes the KV snapshot only when rows actually changed. */
export async function expireStaleBans(
  db: D1Database,
  cache: KVNamespace,
  now = nowSec(),
): Promise<number> {
  const res = await db
    .prepare('UPDATE fs_bans SET active = 0 WHERE active = 1 AND expires_at <= ?')
    .bind(now)
    .run();
  const expired = res.meta.changes ?? 0;
  if (expired > 0) {
    await recordAudit(db, 0, 'expire', `${expired} ban(s)`, 'cron sweep', now);
    await rebuildBlocklistSnapshot(db, cache, now);
  }
  return expired;
}

export async function buildDigestHtml(db: D1Database, now = nowSec()): Promise<string> {
  const dayAgo = now - 86_400;
  const [agentsRow, activeBansRow, eventsRow, pendingRow] = await Promise.all([
    db.prepare('SELECT COUNT(*) AS n FROM fs_agents WHERE enabled = 1').first<{ n: number }>(),
    db.prepare('SELECT COUNT(*) AS n FROM fs_bans WHERE active = 1 AND expires_at > ?').bind(now).first<{ n: number }>(),
    db.prepare('SELECT COUNT(*) AS n FROM fs_events WHERE created_at >= ?').bind(dayAgo).first<{ n: number }>(),
    db.prepare("SELECT COUNT(*) AS n FROM fs_candidates WHERE status = 'pending'").first<{ n: number }>(),
  ]);

  const { results: topIps } = await db
    .prepare(
      'SELECT ip, COUNT(*) AS hits, COUNT(DISTINCT agent_name) AS servers ' +
        'FROM fs_events WHERE created_at >= ? GROUP BY ip ORDER BY servers DESC, hits DESC LIMIT 5',
    )
    .bind(dayAgo)
    .all<{ ip: string; hits: number; servers: number }>();

  const { results: soonBans } = await db
    .prepare('SELECT target, expires_at FROM fs_bans WHERE active = 1 AND expires_at > ? ORDER BY expires_at ASC LIMIT 3')
    .bind(now)
    .all<{ target: string; expires_at: number }>();

  const lines = [
    '<b>🛡 Fleet Shield — 24h Digest</b>',
    `Servers: <b>${agentsRow?.n ?? 0}</b> · Active bans: <b>${activeBansRow?.n ?? 0}</b> · Events (24h): <b>${eventsRow?.n ?? 0}</b> · Pending alerts: <b>${pendingRow?.n ?? 0}</b>`,
  ];
  if (topIps.length) {
    lines.push('', '<b>Top Offending IPs (24h):</b>');
    for (const row of topIps) {
      lines.push(`• <code>${escapeHtml(row.ip)}</code> — ${row.hits} hit(s) on ${row.servers} server(s)`);
    }
  }
  if (soonBans.length) {
    lines.push('', '<b>Next Expiring Bans:</b>');
    for (const b of soonBans) {
      lines.push(`• <code>${escapeHtml(b.target)}</code> (${escapeHtml(formatDuration(b.expires_at - now))} left)`);
    }
  }
  return lines.join('\n');
}

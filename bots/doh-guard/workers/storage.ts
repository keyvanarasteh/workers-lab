import { log, nowSec, paginate, sha256Hex, type Env, type Page } from '@workers-lab/engine';
import {
  normalizeDomain,
  type FirewallMode,
  type PolicyDecision,
  type PolicyRule,
  type PolicySnapshot,
  type RuleAction,
  type SinkholeMode,
} from './policy';

export const POLICY_CACHE_KEY = 'doh:policy:v1';
export const FEED_META_KEY = 'doh:feed:meta';
export const POLICY_CACHE_TTL_SEC = 86_400;

export type AlertStatus = 'open' | 'allowed' | 'locked' | 'acked';

export interface DohRuleRow {
  domain: string;
  action: RuleAction;
  category: string;
  match_subdomains: number;
  created_by: number | null;
  created_at: number;
}

export interface DohAlertRow {
  id: number;
  domain: string;
  category: string;
  status: AlertStatus;
  created_at: number;
}

export interface DohAuditRow {
  id: number;
  actor_id: number;
  action: string;
  target: string;
  detail: string | null;
  created_at: number;
}

export interface DohStatsSummary {
  total: number;
  allowed: number;
  blocked: number;
  blockRatio: number;
  topBlocked: { domain: string; hits: number }[];
}

export interface FeedSyncMeta {
  lastSyncAt: number;
  feedsSynced: number;
  domainsUpserted: number;
}

function parseMode(raw: string | undefined): FirewallMode {
  return raw === 'strict' || raw === 'lockdown' ? raw : 'normal';
}

function parseSinkhole(raw: string | undefined): SinkholeMode {
  return raw === 'nxdomain' ? 'nxdomain' : 'zero_ip';
}

export async function getSettings(db: D1Database): Promise<{ mode: FirewallMode; sinkholeMode: SinkholeMode }> {
  const { results } = await db
    .prepare("SELECT key, value FROM doh_settings WHERE key IN ('firewall_mode', 'sinkhole_mode')")
    .all<{ key: string; value: string }>();
  let mode: FirewallMode = 'normal';
  let sinkholeMode: SinkholeMode = 'zero_ip';
  for (const row of results) {
    if (row.key === 'firewall_mode') mode = parseMode(row.value);
    if (row.key === 'sinkhole_mode') sinkholeMode = parseSinkhole(row.value);
  }
  return { mode, sinkholeMode };
}

export async function setSetting(
  db: D1Database,
  key: 'firewall_mode' | 'sinkhole_mode',
  value: string,
  actorId: number,
  now = nowSec(),
): Promise<void> {
  await db
    .prepare(
      'INSERT INTO doh_settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, ?) ' +
      'ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at',
    )
    .bind(key, value, actorId, now)
    .run();
}

export async function upsertRule(
  db: D1Database,
  input: {
    domain: string;
    action: RuleAction;
    category?: string;
    matchSubdomains?: boolean;
    createdBy?: number | null;
    now?: number;
  },
): Promise<string> {
  const domain = normalizeDomain(input.domain);
  if (!domain) throw new Error(`Invalid domain: ${input.domain}`);
  const category = (input.category ?? 'custom').trim().slice(0, 40) || 'custom';
  const matchSub = input.matchSubdomains === false ? 0 : 1;
  const createdAt = input.now ?? nowSec();
  await db
    .prepare(
      'INSERT INTO doh_rules (domain, action, category, match_subdomains, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?) ' +
      'ON CONFLICT(domain) DO UPDATE SET action = excluded.action, category = excluded.category, ' +
      'match_subdomains = excluded.match_subdomains, created_by = excluded.created_by, created_at = excluded.created_at',
    )
    .bind(domain, input.action, category, matchSub, input.createdBy ?? null, createdAt)
    .run();
  return domain;
}

/**
 * Inserts feed-sourced block rules without overwriting explicit admin allow/custom rules.
 * Chunks statements via `db.batch()` so total D1 query count stays well inside free-tier limits.
 */
export async function upsertFeedRules(
  db: D1Database,
  domains: readonly string[],
  category: string,
  now = nowSec(),
): Promise<number> {
  const cleanCategory = category.trim().slice(0, 40) || 'feed';
  const normalized: string[] = [];
  for (const raw of domains) {
    const d = normalizeDomain(raw);
    if (d) normalized.push(d);
  }
  if (!normalized.length) return 0;

  const stmt = db.prepare(
    "INSERT INTO doh_rules (domain, action, category, match_subdomains, created_by, created_at) VALUES (?, 'block', ?, 1, NULL, ?) " +
    'ON CONFLICT(domain) DO NOTHING',
  );
  const CHUNK_SIZE = 40;
  let inserted = 0;
  for (let i = 0; i < normalized.length; i += CHUNK_SIZE) {
    const chunk = normalized.slice(i, i + CHUNK_SIZE);
    const results = await db.batch(chunk.map((domain) => stmt.bind(domain, cleanCategory, now)));
    for (const r of results) inserted += r.meta?.changes ?? 0;
  }
  return inserted;
}

export async function deleteRule(db: D1Database, rawDomain: string): Promise<boolean> {
  const domain = normalizeDomain(rawDomain);
  if (!domain) return false;
  const res = await db.prepare('DELETE FROM doh_rules WHERE domain = ?').bind(domain).run();
  return (res.meta?.changes ?? 0) > 0;
}

export async function listRules(
  db: D1Database,
  opts: { page?: number; size?: number; action?: RuleAction } = {},
): Promise<Page<DohRuleRow> & { total: number }> {
  const where = opts.action ? 'WHERE action = ?' : '';
  const binds: unknown[] = opts.action ? [opts.action] : [];
  const pageResult = await paginate<DohRuleRow>(
    db,
    `SELECT domain, action, category, match_subdomains, created_by, created_at FROM doh_rules ${where} ORDER BY created_at DESC, domain ASC`,
    binds,
    { page: opts.page ?? 0, size: opts.size ?? 10 },
  );
  const countRow = await db
    .prepare(`SELECT COUNT(*) AS cnt FROM doh_rules ${where}`)
    .bind(...binds)
    .first<{ cnt: number }>();
  return { ...pageResult, total: Number(countRow?.cnt ?? 0) };
}

export async function countRules(db: D1Database): Promise<{ total: number; blocked: number; allowed: number }> {
  const row = await db
    .prepare(
      'SELECT COUNT(*) AS total, ' +
      "SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END) AS blocked, " +
      "SUM(CASE WHEN action = 'allow' THEN 1 ELSE 0 END) AS allowed " +
      'FROM doh_rules',
    )
    .first<{ total: number; blocked: number | null; allowed: number | null }>();
  return {
    total: Number(row?.total ?? 0),
    blocked: Number(row?.blocked ?? 0),
    allowed: Number(row?.allowed ?? 0),
  };
}

export async function recordQueryLog(
  db: D1Database,
  entry: {
    domain: string;
    qtype: string;
    decision: PolicyDecision;
    matchedRule: string | null;
    category: string | null;
    profileHash: string;
    createdAt?: number;
  },
): Promise<void> {
  await db
    .prepare(
      'INSERT INTO doh_query_logs (domain, qtype, decision, matched_rule, category, profile_hash, created_at) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?)',
    )
    .bind(
      entry.domain,
      entry.qtype,
      entry.decision,
      entry.matchedRule,
      entry.category,
      entry.profileHash,
      entry.createdAt ?? nowSec(),
    )
    .run();
}

export async function recordAudit(
  db: D1Database,
  entry: { actorId: number; action: string; target: string; detail?: string | null; createdAt?: number },
): Promise<void> {
  await db
    .prepare('INSERT INTO doh_audit_logs (actor_id, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?)')
    .bind(entry.actorId, entry.action, entry.target, entry.detail ?? null, entry.createdAt ?? nowSec())
    .run();
}

export async function listRecentAudits(db: D1Database, limit = 10): Promise<DohAuditRow[]> {
  const { results } = await db
    .prepare('SELECT id, actor_id, action, target, detail, created_at FROM doh_audit_logs ORDER BY created_at DESC, id DESC LIMIT ?')
    .bind(limit)
    .all<DohAuditRow>();
  return results;
}

export async function createAlert(
  db: D1Database,
  entry: { domain: string; category: string; createdAt?: number },
): Promise<number> {
  const row = await db
    .prepare("INSERT INTO doh_alerts (domain, category, status, created_at) VALUES (?, ?, 'open', ?) RETURNING id")
    .bind(entry.domain, entry.category, entry.createdAt ?? nowSec())
    .first<{ id: number }>();
  return Number(row?.id ?? 0);
}

export async function getAlertById(db: D1Database, id: number): Promise<DohAlertRow | null> {
  const row = await db
    .prepare('SELECT id, domain, category, status, created_at FROM doh_alerts WHERE id = ?')
    .bind(id)
    .first<DohAlertRow>();
  return row ?? null;
}

export async function updateAlertStatus(db: D1Database, id: number, status: AlertStatus): Promise<boolean> {
  const res = await db.prepare('UPDATE doh_alerts SET status = ? WHERE id = ?').bind(status, id).run();
  return (res.meta?.changes ?? 0) > 0;
}

export async function listOpenAlerts(db: D1Database, limit = 10): Promise<DohAlertRow[]> {
  const { results } = await db
    .prepare("SELECT id, domain, category, status, created_at FROM doh_alerts WHERE status = 'open' ORDER BY created_at DESC, id DESC LIMIT ?")
    .bind(limit)
    .all<DohAlertRow>();
  return results;
}

export async function getStats(db: D1Database, windowHours: 24 | 168 = 24, now = nowSec()): Promise<DohStatsSummary> {
  const since = now - windowHours * 3_600;
  const sum = await db
    .prepare(
      'SELECT COUNT(*) AS total, ' +
      "SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END) AS allowed, " +
      "SUM(CASE WHEN decision IN ('SINKHOLE', 'NXDOMAIN', 'DENY') THEN 1 ELSE 0 END) AS blocked " +
      'FROM doh_query_logs WHERE created_at >= ?',
    )
    .bind(since)
    .first<{ total: number; allowed: number | null; blocked: number | null }>();

  const top = await db
    .prepare(
      "SELECT domain, COUNT(*) AS hits FROM doh_query_logs WHERE created_at >= ? AND decision IN ('SINKHOLE', 'NXDOMAIN', 'DENY') " +
      'GROUP BY domain ORDER BY hits DESC, domain ASC LIMIT 5',
    )
    .bind(since)
    .all<{ domain: string; hits: number }>();

  const total = Number(sum?.total ?? 0);
  const allowed = Number(sum?.allowed ?? 0);
  const blocked = Number(sum?.blocked ?? 0);
  return {
    total,
    allowed,
    blocked,
    blockRatio: total > 0 ? blocked / total : 0,
    topBlocked: top.results.map((r) => ({ domain: r.domain, hits: Number(r.hits) })),
  };
}

export async function loadPolicyFromDb(db: D1Database): Promise<PolicySnapshot> {
  const [settings, rulesRes] = await Promise.all([
    getSettings(db),
    db
      .prepare('SELECT domain, action, category, match_subdomains FROM doh_rules ORDER BY domain ASC')
      .all<{ domain: string; action: RuleAction; category: string; match_subdomains: number }>(),
  ]);

  const rules: PolicyRule[] = rulesRes.results.map((r) => ({
    domain: r.domain,
    action: r.action,
    category: r.category,
    matchSubdomains: Boolean(r.match_subdomains),
  }));

  return {
    mode: settings.mode,
    sinkholeMode: settings.sinkholeMode,
    rules,
  };
}

/**
 * Guarded KV write: Cloudflare KV caps accounts at 1,000 writes/day.
 * A refused write logs a warning and returns false so commands and cron runs continue cleanly.
 */
export async function tryKvPut(
  cache: KVNamespace | undefined,
  key: string,
  value: string,
  ttlSec = POLICY_CACHE_TTL_SEC,
): Promise<boolean> {
  if (!cache) return false;
  try {
    await cache.put(key, value, { expirationTtl: ttlSec });
    return true;
  } catch (e) {
    log('warn', 'doh-guard kv write failed', { key, error: String(e) });
    return false;
  }
}

function isValidSnapshot(value: unknown): value is PolicySnapshot {
  if (!value || typeof value !== 'object') return false;
  const obj = value as Partial<PolicySnapshot>;
  return (
    (obj.mode === 'normal' || obj.mode === 'strict' || obj.mode === 'lockdown') &&
    (obj.sinkholeMode === 'zero_ip' || obj.sinkholeMode === 'nxdomain') &&
    Array.isArray(obj.rules)
  );
}

/**
 * Reads cached policy snapshot from KV; falls back to D1 on miss.
 * Never writes to KV on the hot DNS query path unless `populateCache: true` is explicitly passed.
 */
export async function loadPolicySnapshot(
  env: Pick<Env, 'DB' | 'CACHE'>,
  opts: { populateCache?: boolean } = {},
): Promise<PolicySnapshot> {
  if (env.CACHE) {
    try {
      const raw = await env.CACHE.get(POLICY_CACHE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as unknown;
        if (isValidSnapshot(parsed)) return parsed;
      }
    } catch (e) {
      log('warn', 'doh-guard kv read failed', { key: POLICY_CACHE_KEY, error: String(e) });
    }
  }
  const snapshot = await loadPolicyFromDb(env.DB);
  if (opts.populateCache) {
    await tryKvPut(env.CACHE, POLICY_CACHE_KEY, JSON.stringify(snapshot));
  }
  return snapshot;
}

/** Refreshes the low-churn KV policy snapshot; call ONLY after admin mutations or scheduled sync. */
export async function invalidatePolicyCache(env: Pick<Env, 'DB' | 'CACHE'>): Promise<PolicySnapshot> {
  const snapshot = await loadPolicyFromDb(env.DB);
  await tryKvPut(env.CACHE, POLICY_CACHE_KEY, JSON.stringify(snapshot));
  return snapshot;
}

export async function saveFeedSyncMeta(env: Pick<Env, 'CACHE'>, meta: FeedSyncMeta): Promise<boolean> {
  return tryKvPut(env.CACHE, FEED_META_KEY, JSON.stringify(meta));
}

export async function readFeedSyncMeta(env: Pick<Env, 'CACHE'>): Promise<FeedSyncMeta | null> {
  if (!env.CACHE) return null;
  try {
    const raw = await env.CACHE.get(FEED_META_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<FeedSyncMeta>;
    if (typeof parsed.lastSyncAt === 'number') {
      return {
        lastSyncAt: parsed.lastSyncAt,
        feedsSynced: Number(parsed.feedsSynced ?? 0),
        domainsUpserted: Number(parsed.domainsUpserted ?? 0),
      };
    }
  } catch {
    return null;
  }
  return null;
}

/** Opaque SHA-256 hash so raw client IPs never enter D1 telemetry or rate-limit keys. */
export async function hashClientProfile(rawClientKey: string, salt = 'doh-guard'): Promise<string> {
  const digest = await sha256Hex(`${salt}:${rawClientKey}`);
  return digest.slice(0, 16);
}

/** Deletes user-created rules and audit records for `/forget`, and clears user references in settings. */
export async function forgetUser(db: D1Database, userId: number): Promise<void> {
  await db.batch([
    db.prepare('DELETE FROM doh_rules WHERE created_by = ?').bind(userId),
    db.prepare('DELETE FROM doh_audit_logs WHERE actor_id = ?').bind(userId),
    db.prepare('UPDATE doh_settings SET updated_by = NULL WHERE updated_by = ?').bind(userId),
  ]);
}

export async function cleanupOldLogs(
  db: D1Database,
  retentionDays = 14,
  now = nowSec(),
): Promise<{ deletedLogs: number; deletedAlerts: number }> {
  const cutoff = now - retentionDays * 86_400;
  const [logsRes, alertsRes] = await db.batch([
    db.prepare('DELETE FROM doh_query_logs WHERE created_at < ?').bind(cutoff),
    db.prepare("DELETE FROM doh_alerts WHERE status != 'open' AND created_at < ?").bind(cutoff),
  ]);
  return {
    deletedLogs: logsRes?.meta?.changes ?? 0,
    deletedAlerts: alertsRes?.meta?.changes ?? 0,
  };
}

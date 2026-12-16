import { acquireLock, envOf, list, log, type Env } from '@workers-lab/engine';
import { isExposure, SENSITIVE_PORTS, type Batch, type FwEvent } from './parse';

/** This module's own variables (wrangler.jsonc `vars`) and its one secret (`wrangler secret put INGEST_SECRET`). */
export interface FlaEnv {
  INGEST_SECRET?: string;
  BURST_THRESHOLD?: string;
  BURST_WINDOW_SEC?: string;
  ESCALATE_AFTER_SEC?: string;
  TRUSTED_CIDRS?: string;
}

export interface FlaConfig {
  threshold: number;
  windowSec: number;
  escalateAfter: number;
  trusted: string[];
}

const int = (raw: string | undefined, fallback: number, min: number, max: number) => {
  const n = Number(raw);
  return Number.isInteger(n) && n >= min && n <= max ? n : fallback;
};

export function config(env: Env): FlaConfig {
  const e = envOf<FlaEnv>({ env });
  return {
    threshold: int(e.BURST_THRESHOLD, 20, 3, 10_000),
    windowSec: int(e.BURST_WINDOW_SEC, 300, 60, 3_600),
    escalateAfter: int(e.ESCALATE_AFTER_SEC, 900, 60, 43_200),
    trusted: list(e.TRUSTED_CIDRS),
  };
}

export const MUTE_PREFIX = 'fla:mute:';
export const MUTE_TTL_SEC = 3_600;

/**
 * Caps per batch. The free plan allows 50 D1 queries per invocation (knowledge/10); this module keeps all
 * binding calls of one ingest request (D1 + KV + Queue) under 50:
 *
 *   rate limit + replay lock + one db.batch for roll-ups and burst windows    3 D1
 *   exposure locks, one per distinct src:port, at most MAX_EXPOSURE_PAIRS   + 10 D1
 *   mute reads, at most MAX_MUTE_CHECKS                                     + 10 KV
 *   new incidents, at most MAX_INCIDENTS                                    +  5 D1
 *   alert + delayed escalation per incident (module.ts)                     + 10 Queue
 *                                                                           = 38 < 50
 */
export const MAX_STAT_ROWS = 300;
export const MAX_BURST_SOURCES = 100;
export const MAX_INCIDENTS = 5;
export const MAX_EXPOSURE_PAIRS = 10;
export const MAX_MUTE_CHECKS = 10;

export interface Incident {
  id: number;
  kind: 'burst' | 'exposure';
  severity: 'medium' | 'high' | 'critical';
  sensor: string;
  src: string;
  dport: number;
  hits: number;
  status: 'open' | 'acked' | 'muted' | 'escalated';
  created_at: number;
  acked_by: number | null;
  acked_at: number | null;
}

interface SourceTally {
  hits: number;
  port: number;
  portHits: Map<number, number>;
  sensitive: boolean;
}

export async function isMuted(cache: KVNamespace, src: string): Promise<boolean> {
  try {
    return (await cache.get(`${MUTE_PREFIX}${src}`)) !== null;
  } catch {
    return false; // a failed read alarms rather than hides an attack
  }
}

async function openIncident(db: D1Database, i: Omit<Incident, 'id' | 'status' | 'acked_by' | 'acked_at'>): Promise<number | null> {
  const row = await db
    .prepare('INSERT INTO fla_incidents (kind, severity, sensor, src, dport, hits, status, created_at) VALUES (?, ?, ?, ?, ?, ?, \'open\', ?) RETURNING id')
    .bind(i.kind, i.severity, i.sensor, i.src, i.dport, i.hits, i.created_at)
    .first<{ id: number }>();
  return row?.id ?? null;
}

export interface Recorded {
  stored: number;
  dropped: number;
  incidents: number[];
}

/**
 * Writes one verified batch: hourly roll-ups, noise counters, per-source burst windows, and an incident
 * for each source whose blocked hits cross the threshold in this window (once per window) or that was
 * allowed in on a sensitive port (once per hour).
 */
export async function record(db: D1Database, cache: KVNamespace, sensor: string, batch: Batch, now: number, cfg: FlaConfig): Promise<Recorded> {
  const hour = Math.floor(now / 3_600) * 3_600;

  const rollup = new Map<string, { src: string; dport: number; proto: string; action: string; hits: number }>();
  const blocked = new Map<string, SourceTally>();
  let dropped = 0;
  for (const e of batch.events) {
    const key = `${e.src}|${e.dport}|${e.proto}|${e.action}`;
    const row = rollup.get(key);
    if (row) row.hits++;
    else if (rollup.size < MAX_STAT_ROWS) rollup.set(key, { src: e.src, dport: e.dport, proto: e.proto, action: e.action, hits: 1 });
    else dropped++;

    if (e.action !== 'block') continue;
    let t = blocked.get(e.src);
    if (!t) {
      if (blocked.size >= MAX_BURST_SOURCES) continue;
      t = { hits: 0, port: e.dport, portHits: new Map(), sensitive: false };
      blocked.set(e.src, t);
    }
    t.hits++;
    t.sensitive ||= SENSITIVE_PORTS.has(e.dport);
    const ph = (t.portHits.get(e.dport) ?? 0) + 1;
    t.portHits.set(e.dport, ph);
    if (ph > (t.portHits.get(t.port) ?? 0)) t.port = e.dport;
  }

  const writes: D1PreparedStatement[] = [...rollup.values()].map((r) =>
    db.prepare(
      'INSERT INTO fla_stats (hour, sensor, src, dport, proto, action, hits) VALUES (?, ?, ?, ?, ?, ?, ?) ' +
      'ON CONFLICT (hour, sensor, src, dport, proto, action) DO UPDATE SET hits = hits + excluded.hits',
    ).bind(hour, sensor, r.src, r.dport, r.proto, r.action, r.hits),
  );
  if (batch.noise || batch.trusted) {
    writes.push(db.prepare(
      'INSERT INTO fla_noise (hour, sensor, noise, trusted) VALUES (?, ?, ?, ?) ' +
      'ON CONFLICT (hour, sensor) DO UPDATE SET noise = noise + excluded.noise, trusted = trusted + excluded.trusted',
    ).bind(hour, sensor, batch.noise, batch.trusted));
  }
  const win = Math.floor(now / cfg.windowSec);
  const sources = [...blocked.entries()];
  const burstAt = writes.length;
  for (const [src, t] of sources) {
    writes.push(db.prepare(
      'INSERT INTO fla_bursts (src, win, hits) VALUES (?, ?, ?) ON CONFLICT (src, win) DO UPDATE SET hits = hits + excluded.hits RETURNING hits',
    ).bind(src, win, t.hits));
  }
  const results = writes.length ? await db.batch<{ hits: number }>(writes) : [];

  const incidents: number[] = [];
  let muteChecks = 0;
  // past MAX_MUTE_CHECKS reads a source counts as not muted: like a failed read, it alarms rather than hides an attack
  const muted = async (src: string) => muteChecks++ < MAX_MUTE_CHECKS && isMuted(cache, src);
  for (const [i, [src, t]] of sources.entries()) {
    if (incidents.length >= MAX_INCIDENTS) break;
    const total = results[burstAt + i]?.results?.[0]?.hits ?? t.hits;
    const before = total - t.hits;
    // only the batch that crosses the line opens an incident: one alarm per source per window
    if (!(before < cfg.threshold && total >= cfg.threshold)) continue;
    if (await muted(src)) continue;
    const id = await openIncident(db, {
      kind: 'burst',
      severity: t.sensitive || total >= cfg.threshold * 3 ? 'high' : 'medium',
      sensor, src, dport: t.port, hits: total, created_at: now,
    });
    if (id !== null) incidents.push(id);
  }

  // one lock query per distinct src:port, not per line: 200 ALLOW lines to one SSH port are one check
  const pairs = new Set<string>();
  const exposures: FwEvent[] = [];
  for (const e of batch.events) {
    if (exposures.length >= MAX_EXPOSURE_PAIRS) break;
    if (!isExposure(e)) continue;
    const pair = `${e.src}|${e.dport}`;
    if (pairs.has(pair)) continue;
    pairs.add(pair);
    exposures.push(e);
  }
  for (const e of exposures) {
    if (incidents.length >= MAX_INCIDENTS) break;
    if (!(await acquireLock(db, `fla:exp:${e.src}:${e.dport}`, 3_600))) continue;
    if (await muted(e.src)) continue;
    const id = await openIncident(db, { kind: 'exposure', severity: 'critical', sensor, src: e.src, dport: e.dport, hits: 1, created_at: now });
    if (id !== null) incidents.push(id);
  }

  if (dropped) log('warn', 'fla roll-up cap reached', { sensor, dropped });
  return { stored: batch.events.length - dropped, dropped, incidents };
}

export async function getIncident(db: D1Database, id: number): Promise<Incident | null> {
  return db.prepare('SELECT * FROM fla_incidents WHERE id = ?').bind(id).first<Incident>();
}

/** Moves an incident only from the states listed; false when someone else got there first. */
export async function transition(db: D1Database, id: number, to: Incident['status'], from: Incident['status'][], userId: number | null, now: number): Promise<boolean> {
  const marks = from.map(() => '?').join(', ');
  const ack = to === 'acked' || to === 'muted';
  const res = await db
    .prepare(`UPDATE fla_incidents SET status = ?${ack ? ', acked_by = ?, acked_at = ?' : ''} WHERE id = ? AND status IN (${marks})`)
    .bind(...(ack ? [to, userId, now] : [to]), id, ...from)
    .run();
  return (res.meta?.changes ?? 0) > 0;
}

export async function mute(cache: KVNamespace, src: string): Promise<boolean> {
  try {
    // KV writes are a daily quota (1,000): only a human tap writes here, never a log line
    await cache.put(`${MUTE_PREFIX}${src}`, '1', { expirationTtl: MUTE_TTL_SEC });
    return true;
  } catch (e) {
    log('warn', 'fla mute write failed', { error: String(e) });
    return false;
  }
}

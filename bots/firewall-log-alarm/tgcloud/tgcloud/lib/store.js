import { cache, db, kv, tasks } from 'sdk';
import { asc, desc, eq, gt, inArray, lt } from 'sdk/db';
import { chats, incidents, noise, stats } from '../schema.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { parseIp } from './ip.js';
import { UserError } from './engine/validate.js';
import { isExposure, parseBatch, SENSITIVE_PORTS } from './parse.js';

export const now = () => Math.floor(Date.now() / 1000);

export const SETTINGS_KEY = 'fla:settings';
export const DEFAULTS = { threshold: 20, windowSec: 300, escalateAfter: 900, trusted: [] };
export const MUTE_TTL_SEC = 3600;
export const MAX_LINES = 500;
export const MAX_STAT_ROWS = 300;
/** A module run may queue 10 tasks: 9 alerts (one per incident) + 1 escalation check for the whole batch. */
export const MAX_INCIDENTS = 9;
export const MAX_EXPOSURE_PAIRS = 10;

const clampInt = (v, d, min, max) => (Number.isInteger(v) && v >= min && v <= max ? v : d);

/** Settings live in `kv` (Serverless has no environment variables); only tasks/setup.js writes them. */
export async function settings() {
  const s = (await kv.get(SETTINGS_KEY)) ?? {};
  const trusted = Array.isArray(s.trusted) ? s.trusted.filter((c) => typeof c === 'string' && parseIp(c.split('/')[0])) : [];
  return {
    threshold: clampInt(s.threshold, DEFAULTS.threshold, 3, 10000),
    windowSec: clampInt(s.windowSec, DEFAULTS.windowSec, 60, 3600),
    escalateAfter: clampInt(s.escalateAfter, DEFAULTS.escalateAfter, 60, 86400),
    trusted,
  };
}

export async function isMuted(src) {
  try {
    return (await cache.get(`fla:mute:${src}`)) !== null;
  } catch {
    return false; // a lost or refused read alarms rather than hides an attack
  }
}

async function addHits(key, row, n) {
  const old = await db.select().from(stats).where(eq(stats.key, key)).get();
  const hits = (old?.hits ?? 0) + n;
  await db.insert(stats).values({ key, ...row, hits }).onConflictDoUpdate({ target: stats.key, set: { hits } }).run();
}

async function openIncident(fields) {
  const id = await kv.incr('fla:seq', 1); // short, unique ids for the buttons
  await db.insert(incidents).values({ id, ...fields, status: 'open', createdAt: now(), closedAt: null }).run();
  return id;
}

/**
 * One parsed batch: roll-ups, noise counters, a burst counter per source on the atomic `cache.incr`,
 * and an incident for a source that crosses the threshold in this window (once) or that was allowed in on a
 * sensitive port (once per hour). Each incident queues its alert and a delayed escalation check.
 */
export async function record(sensor, batch, cfg) {
  const t = now();
  const hour = Math.floor(t / 3600) * 3600;

  const rollup = new Map();
  const blocked = new Map();
  let dropped = 0;
  for (const e of batch.events) {
    const key = [hour, sensor, e.src, e.dport, e.proto, e.action].join('|');
    const r = rollup.get(key);
    if (r) r.hits++;
    else if (rollup.size < MAX_STAT_ROWS) rollup.set(key, { row: { hour, sensor, src: e.src, dport: e.dport, proto: e.proto, action: e.action }, hits: 1 });
    else dropped++;
    if (e.action !== 'block') continue;
    const b = blocked.get(e.src) ?? { hits: 0, ports: new Map(), sensitive: false };
    b.hits++;
    b.sensitive ||= SENSITIVE_PORTS.has(e.dport);
    b.ports.set(e.dport, (b.ports.get(e.dport) ?? 0) + 1);
    blocked.set(e.src, b);
  }
  for (const [key, { row, hits }] of rollup) await addHits(key, row, hits);
  if (batch.noise || batch.trusted) {
    const key = `${hour}|${sensor}`;
    const old = await db.select().from(noise).where(eq(noise.key, key)).get();
    const set = { noise: (old?.noise ?? 0) + batch.noise, trusted: (old?.trusted ?? 0) + batch.trusted };
    await db.insert(noise).values({ key, hour, sensor, ...set }).onConflictDoUpdate({ target: noise.key, set }).run();
  }

  const opened = [];
  const win = Math.floor(t / cfg.windowSec);
  for (const [src, b] of [...blocked].slice(0, 100)) {
    if (opened.length >= MAX_INCIDENTS) break;
    let total = b.hits;
    try {
      total = await cache.incr(`fla:b:${src}:${win}`, b.hits, { ttl: cfg.windowSec * 2 });
    } catch {
      // a refused counter: judge this batch on its own
    }
    if (!(total - b.hits < cfg.threshold && total >= cfg.threshold)) continue;
    if (await isMuted(src)) continue;
    const dport = [...b.ports].sort((x, y) => y[1] - x[1])[0][0];
    opened.push(await openIncident({ kind: 'burst', severity: b.sensitive || total >= cfg.threshold * 3 ? 'high' : 'medium', sensor, src, dport, hits: total }));
  }
  // one cache.add per distinct src:port, not per line: 200 ALLOW lines to one SSH port are one check
  const pairs = new Set();
  const exposures = [];
  for (const e of batch.events) {
    if (exposures.length >= MAX_EXPOSURE_PAIRS) break;
    if (!isExposure(e)) continue;
    const pair = `${e.src}|${e.dport}`;
    if (pairs.has(pair)) continue;
    pairs.add(pair);
    exposures.push(e);
  }
  for (const e of exposures) {
    if (opened.length >= MAX_INCIDENTS) break;
    if (!(await cache.add(`fla:exp:${e.src}:${e.dport}`, 1, { ttl: 3600 }))) continue;
    if (await isMuted(e.src)) continue;
    opened.push(await openIncident({ kind: 'exposure', severity: 'critical', sensor, src: e.src, dport: e.dport, hits: 1 }));
  }

  // every incident gets its alert: at most MAX_INCIDENTS (9) alerts + 1 escalation = the 10-task limit
  for (const id of opened) await tasks.enqueue('alert', { id });
  if (opened.length) await tasks.enqueue('escalate', { ids: opened }, { delay: cfg.escalateAfter });
  return { events: batch.events.length - dropped, noise: batch.noise, trusted: batch.trusted, ignored: batch.ignored + dropped, incidents: opened.length };
}

export const SENSOR = /^[a-z0-9][a-z0-9-]{0,31}$/;

/** Parse, filter and record pasted log lines. Callers have already checked that the sender is an admin. */
export async function ingest(sensor, text) {
  if (!SENSOR.test(sensor)) throw new UserError('Sensor name: lowercase letters, digits and hyphens (max 32).');
  if (String(text ?? '').length > 64 * 1024) throw new UserError('At most 64 KB of log lines at a time.');
  const cfg = await settings();
  return record(sensor, parseBatch(text, cfg.trusted, MAX_LINES), cfg);
}

export const getIncident = (id) => db.select().from(incidents).where(eq(incidents.id, id)).get();

/** Moves an incident only from the listed states; null when it is gone or someone got there first. */
export async function transition(id, to, from) {
  const inc = await getIncident(id);
  if (!inc || !from.includes(inc.status)) return null;
  const set = { status: to, closedAt: to === 'acked' || to === 'muted' ? now() : null };
  await db.insert(incidents).values({ ...inc, ...set }).onConflictDoUpdate({ target: incidents.id, set }).run();
  return { ...inc, ...set };
}

export async function mute(src) {
  try {
    return await cache.set(`fla:mute:${src}`, 1, { ttl: MUTE_TTL_SEC });
  } catch {
    return false;
  }
}

export const unmute = (src) => cache.delete(`fla:mute:${src}`);

export const openIncidents = (limit = 10) =>
  db.select().from(incidents).where(inArray(incidents.status, ['open', 'escalated'])).orderBy(desc(incidents.id)).limit(limit).all();

export function alertText(i, windowSec) {
  const port = i.dport || 'icmp';
  if (i.kind === 'exposure') {
    return `🔥 <b>Open door #${i.id}</b> (critical)\nSensor: <code>${escapeHtml(i.sensor)}</code>\n<code>${escapeHtml(i.src)}</code> from the internet was ALLOWED on port <b>${port}</b>.\nCheck the rule: this port should not be open to the outside.`;
  }
  return `🚨 <b>Attack burst #${i.id}</b> (${escapeHtml(i.severity)})\nSensor: <code>${escapeHtml(i.sensor)}</code>\nSource: <code>${escapeHtml(i.src)}</code>\nMost targeted port: <b>${port}</b>\n${i.hits} blocked connections within ${windowSec} s`;
}

export const alertButtons = (id) => inlineKeyboard([
  [{ text: '✅ Acknowledge', data: `fla:ack:${id}` }, { text: '🔇 Mute 1 hour', data: `fla:mute:${id}` }],
  [{ text: '⏫ Escalate', data: `fla:esc:${id}` }],
]);

export const subscribedChats = (cursor, limit) => {
  let q = db.select().from(chats);
  if (cursor !== undefined) q = q.where(gt(chats.chatId, cursor));
  return q.orderBy(asc(chats.chatId)).limit(limit).all();
};

export async function summary(since) {
  const rows = await db.select().from(stats).where(gt(stats.hour, since - 1)).limit(5000).all();
  const noiseRows = await db.select().from(noise).where(gt(noise.hour, since - 1)).limit(1000).all();
  const sum = (list, f) => list.reduce((n, r) => n + f(r), 0);
  const top = (key) => {
    const m = new Map();
    for (const r of rows) if (r.action === 'block') m.set(r[key], (m.get(r[key]) ?? 0) + r.hits);
    return [...m].sort((a, b) => b[1] - a[1]).slice(0, 5);
  };
  return {
    blocked: sum(rows, (r) => (r.action === 'block' ? r.hits : 0)),
    allowed: sum(rows, (r) => (r.action === 'allow' ? r.hits : 0)),
    sensors: new Set(rows.map((r) => r.sensor)).size,
    noise: sum(noiseRows, (r) => r.noise),
    trusted: sum(noiseRows, (r) => r.trusted),
    open: (await openIncidents(100)).length,
    topSources: top('src').map(([src, hits]) => ({ src, hits })),
    topPorts: top('dport').map(([dport, hits]) => ({ dport, hits })),
  };
}

export function summaryText(s) {
  if (!s.blocked && !s.allowed && !s.noise && !s.trusted) return 'No logs in the last 24 hours. Send some with /ingest or the Mini App.';
  const lines = [
    `<b>Last 24 hours</b> (${s.sensors} sensors)`,
    `Blocked: <b>${s.blocked}</b> · Allowed: <b>${s.allowed}</b>`,
    `Noise (filtered): ${s.noise} · Trusted sources: ${s.trusted}`,
    `Open incidents: <b>${s.open}</b>`,
  ];
  if (s.topSources.length) lines.push('', '<b>Top blocked sources</b>', ...s.topSources.map((r) => `• <code>${escapeHtml(r.src)}</code> — ${r.hits}`));
  if (s.topPorts.length) lines.push('', '<b>Most targeted ports</b>', ...s.topPorts.map((r) => `• ${r.dport || 'icmp'} — ${r.hits}`));
  return lines.join('\n');
}

export async function cleanupOld() {
  const t = now();
  await db.delete(stats).where(lt(stats.hour, t - 14 * 86400)).run();
  await db.delete(noise).where(lt(noise.hour, t - 14 * 86400)).run();
  await db.delete(incidents).where(lt(incidents.createdAt, t - 30 * 86400)).run();
}

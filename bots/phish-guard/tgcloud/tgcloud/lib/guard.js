/**
 * Phish Guard (WRK-07) on Telegram Serverless: the same rules as the Workers half (lib/phish.js is the compiled
 * copy of workers/phish.ts). Links are analyzed, never opened; a breach check sends 5 hex characters out.
 * Admin ids live in kv (tasks/setup); rate limits use cache.incr; data lives in schema.js tables.
 */
import { db, fetch } from 'sdk';
import { eq, inArray } from 'sdk/db';
import { checks, feed, lists, quiz, reports } from '../schema.js';
import { isAdmin } from './engine/admin.js';
import { escapeHtml } from './engine/format.js';
import { rateLimit } from './engine/ratelimit.js';
import { UserError } from './engine/validate.js';
import { analyze, hostCandidates, isPrefix, parseLink, QUIZ, rangeUrl, reasonText } from './phish.js';

export const now = () => Math.floor(Date.now() / 1000);
export const newId = (bytes = 6) => [...crypto.getRandomValues(new Uint8Array(bytes))].map((b) => b.toString(16).padStart(2, '0')).join('');
export const LANG = 'tr';

const LIMITS = { check: [10, 600], report: [5, 3600], breach: [10, 600], quiz: [30, 600] };

/** Throws a UserError when the user is over the limit for this kind of action. */
export async function limit(kind, userId) {
  const [n, sec] = LIMITS[kind];
  if (!(await rateLimit(`pg:${kind}:${userId}`, n, sec))) throw new UserError('⏳ Çok fazla istek. Birkaç dakika sonra tekrar dene.');
}

export async function requireAdmin(userId) {
  if (!(await isAdmin(userId))) throw new UserError('Admins only.');
}

/** Reads a response body as text. (The shared test fake exposes json() only; the platform's fetch has text().) */
export async function bodyText(res) {
  return typeof res.text === 'function' ? res.text() : String(await res.json());
}

export async function listHit(host) {
  const hosts = hostCandidates(host);
  const listed = await db.select().from(lists).where(inArray(lists.host, hosts)).all();
  const fed = await db.select().from(feed).where(inArray(feed.host, hosts)).all();
  return { blocked: listed.some((r) => r.kind === 'block'), allowed: listed.some((r) => r.kind === 'allow'), feed: fed.length > 0 };
}

/** Analyzes a link and stores only host, verdict and score. */
export async function checkLink(userId, raw) {
  let host;
  try {
    host = parseLink(raw).hostname.toLowerCase();
  } catch (e) {
    throw new UserError(e.message);
  }
  const a = analyze(raw, await listHit(host));
  const id = newId();
  await db.insert(checks).values({ id, userId, host: a.host, verdict: a.verdict, score: a.score, at: now() }).run();
  return { a, id };
}

const HEAD = {
  danger: '🚨 <b>TEHLİKELİ</b>',
  suspicious: '⚠️ <b>ŞÜPHELİ</b>',
  clean: '✅ <b>Bilinen bir tehlike işareti bulunmadı</b>',
};

export function renderCheck(a) {
  const reasons = a.reasons.length
    ? a.reasons.map((r) => `• ${escapeHtml(reasonText(r, LANG, a.brand))}`).join('\n')
    : 'Gerekçe yok. Yine de "temiz" ≠ "güvenli": şifre veya kod istiyorsa girme.';
  return `${HEAD[a.verdict]} (risk ${a.score}/100)\nAlan adı: <code>${escapeHtml(a.domain)}</code>\nSunucu: <code>${escapeHtml(a.host)}</code>\n${reasons}\n\n🔒 Bu linki açmadım ve yönlendirmeleri takip etmedim.`;
}

/** Files a report unless the host is already blocked or has an open report. */
export async function fileReport(userId, host, enqueue) {
  const listed = await db.select().from(lists).where(eq(lists.host, host)).get();
  const open = (await db.select().from(reports).where(eq(reports.host, host)).all()).some((r) => r.status === 'open');
  if (listed?.kind === 'block' || open) return 'dup';
  const id = newId();
  await db.insert(reports).values({ id, host, reporter: userId, status: 'open', decidedBy: null, at: now() }).run();
  await enqueue('report', { id, host, by: userId });
  return 'sent';
}

export async function upsertList(host, kind, note, by) {
  const row = { host, kind, note, addedBy: by, addedAt: now() };
  await db.insert(lists).values(row).onConflictDoUpdate({ target: lists.host, set: { kind, note, addedBy: by, addedAt: row.addedAt } }).run();
}

/** Fetches one k-anonymity range: fixed host, 5-character prefix only. */
export async function fetchRange(prefix) {
  if (!isPrefix(prefix)) throw new UserError('Send a 5-character SHA-1 prefix.');
  const res = await fetch(rangeUrl(prefix), { headers: { 'Add-Padding': 'true' } });
  if (!res.ok) throw new Error(`range ${res.status}`);
  return (await bodyText(res)).slice(0, 300_000);
}

export async function answerQuiz(userId, idx, saidPhish) {
  const s = QUIZ[idx];
  if (!s) throw new UserError('Unknown question.');
  const right = s.phish === saidPhish;
  const old = await db.select().from(quiz).where(eq(quiz.userId, userId)).get();
  const row = { userId, correct: (old?.correct ?? 0) + (right ? 1 : 0), total: (old?.total ?? 0) + 1, updatedAt: now() };
  await db.insert(quiz).values(row).onConflictDoUpdate({ target: quiz.userId, set: { correct: row.correct, total: row.total, updatedAt: row.updatedAt } }).run();
  return { right, scenario: s, correct: row.correct, total: row.total };
}

export const randomIndex = (n) => crypto.getRandomValues(new Uint32Array(1))[0] % n;

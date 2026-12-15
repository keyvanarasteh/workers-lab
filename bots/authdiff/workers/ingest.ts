// POST /m/authdiff/ingest — the signed batch from the local os-lab agent.
// Order matters (the instructor's review of PR #50): cheap header checks first, size cap before reading,
// signature before any write, replayed nonces refused, one admin message per batch at most.
// Every unauthenticated refusal looks the same (401 UNAUTHORIZED) and writes nothing, so the route
// cannot be used to enumerate admin ids or to spend the D1 write quota.
import { contextFor, hex, hmacSha256, list, log, problem, rateLimit, safeEqual, json, type Env, type Handler } from '@workers-lab/engine';
import { readBodyWithLimit, validateRawBatch } from './batch';
import { diff } from './diff';
import { audit, listScope, saveRun, useNonce } from './store';
import { notifyRun } from './notify';

export const SIGNATURE_WINDOW_SEC = 300;
export const INGESTS_PER_HOUR = 10;
const NONCE_RE = /^[a-f0-9]{32}$/;
const SIG_RE = /^[a-f0-9]{64}$/;
const ADMIN_RE = /^[0-9]{1,20}$/;

type AuthDiffEnv = Env & { AUTHDIFF_AGENT_KEY?: string };

/**
 * Each admin signs with their own key, derived from the master secret: HMAC(master, "authdiff-agent:<id>").
 * The master never leaves Cloudflare; /agentkey shows an admin only their own derived key, so one admin's
 * agent cannot submit batches in another admin's name.
 */
export async function agentKeyFor(master: string, adminId: string): Promise<string> {
  return hex(await hmacSha256(master, `authdiff-agent:${adminId}`));
}

/** The exact string the agent signs. */
export function signingString(ts: string, nonce: string, adminId: string, bodySha256: string): string {
  return `${ts}.${nonce}.${adminId}.${bodySha256}`;
}

export async function expectedSignature(agentKey: string, ts: string, nonce: string, adminId: string, body: Uint8Array): Promise<string> {
  const bodyHash = hex(await crypto.subtle.digest('SHA-256', body));
  return hex(await hmacSha256(agentKey, signingString(ts, nonce, adminId, bodyHash)));
}

const unauthorized = () => problem(401, 'UNAUTHORIZED');

export const ingest: Handler<Env> = async (req, rawEnv, ctx) => {
  const env = rawEnv as AuthDiffEnv;
  const ip = req.headers.get('cf-connecting-ip') ?? 'unknown';
  if (!(await rateLimit(env.DB, `ad-ingest-ip:${ip}`, 30, 60))) return problem(429, 'Too many requests', undefined, { 'retry-after': '60' });

  // 1. fail closed without a key
  if (!env.AUTHDIFF_AGENT_KEY) return problem(503, 'Ingest is closed', 'Set the AUTHDIFF_AGENT_KEY secret to open it.');

  // 2. cheap header checks, before the body is read
  const adminId = req.headers.get('x-authdiff-admin') ?? '';
  const ts = req.headers.get('x-authdiff-timestamp') ?? '';
  const nonce = req.headers.get('x-authdiff-nonce') ?? '';
  const sig = (req.headers.get('x-authdiff-signature') ?? '').toLowerCase();
  if (!ADMIN_RE.test(adminId) || !/^[0-9]{1,12}$/.test(ts) || !NONCE_RE.test(nonce) || !SIG_RE.test(sig)) return unauthorized();
  if (Math.abs(Math.floor(Date.now() / 1000) - Number(ts)) > SIGNATURE_WINDOW_SEC) return unauthorized();

  // 3. size cap while reading, before anything is decoded or parsed
  const read = await readBodyWithLimit(req);
  if (!read.ok) return problem(413, 'TOO_LARGE', read.message);

  // 4. signature with the admin's derived key; an unknown admin gets the same answer as a bad signature
  const isAdmin = list(env.ADMIN_CHAT_IDS).includes(adminId);
  const key = await agentKeyFor(env.AUTHDIFF_AGENT_KEY, isAdmin ? adminId : 'unknown');
  const expected = await expectedSignature(key, ts, nonce, adminId, read.bytes);
  if (!isAdmin || !safeEqual(sig, expected)) return unauthorized();

  // 5. authenticated from here on: single-use nonce first (a replay never spends the quota), then the quota
  const admin = Number(adminId);
  if (!(await useNonce(env.DB, nonce))) {
    await audit(env.DB, admin, 'ingest', null, 'REPLAY');
    return problem(409, 'REPLAY', 'This nonce was already used.');
  }
  if (!(await rateLimit(env.DB, `ad-ingest:${adminId}`, INGESTS_PER_HOUR, 3600))) {
    await audit(env.DB, admin, 'ingest', null, 'RATE_LIMITED');
    return problem(429, 'RATE_LIMITED', `At most ${INGESTS_PER_HOUR} batches per hour.`, { 'retry-after': '3600' });
  }

  // 6. schema, token-like data and the fail-closed scope check on every record host
  const result = await processBatch(env.DB, admin, read.bytes, 'agent');
  if (!result.ok) return problem(result.code === 'SCOPE_EMPTY' || result.code === 'OUT_OF_SCOPE' ? 403 : 422, result.code, result.message);

  // 7. one summary message to the admin, never more
  const core = contextFor(env, ctx);
  ctx.waitUntil(notifyRun(core, admin, result.runId).catch((e) => log('warn', 'authdiff notify failed', { error: String(e) })));
  return json({ ok: true, run_id: result.runId, counts: result.counts });
};

export type ProcessResult =
  | { ok: true; runId: string; counts: Record<string, number> }
  | { ok: false; code: string; message: string };

/** Shared by the signed route and the Mini App upload: validate, diff, store, audit. */
export async function processBatch(db: D1Database, adminId: number, raw: Uint8Array | string, source: string): Promise<ProcessResult> {
  const scope = await listScope(db);
  const v = validateRawBatch(raw, scope);
  if (!v.ok) {
    await audit(db, adminId, 'ingest', v.target ?? null, v.code);
    return { ok: false, code: v.code, message: v.message };
  }
  const result = diff(v.batch);
  const runId = await saveRun(db, adminId, v.batch, v.targetHosts, result, source);
  await audit(db, adminId, 'ingest', v.targetHost, 'ok');
  return { ok: true, runId, counts: result.counts };
}

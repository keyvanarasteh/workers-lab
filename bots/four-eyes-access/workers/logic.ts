/**
 * four-eyes-access: the rules, separate from Telegram so they can be tested on a real SQLite.
 * Every state change is one conditional UPDATE (`WHERE status = 'pending'`), so two admins pressing
 * a button at the same moment can never grant twice.
 */
import { hex, hmacSha256, safeEqual, UserError } from '@workers-lab/engine';

export const APPROVALS_NEEDED = 2;
/** A request nobody decided in an hour is stale: the reason it was asked for is probably gone. */
export const PENDING_TTL_SEC = 60 * 60;
export const AUDIT_KEEP_SEC = 90 * 86_400;
export const ROW_KEEP_SEC = 90 * 86_400;
/** Signed events older or newer than this are refused (replay window). */
export const EVENT_SKEW_SEC = 300;

export type Status = 'pending' | 'approved' | 'denied' | 'cancelled' | 'expired' | 'revoked';

export interface AccessRequest {
  id: number;
  requester_id: number;
  resource: string;
  minutes: number;
  reason: string;
  status: Status;
  created_at: number;
  decided_at: number | null;
  expires_at: number | null;
}

export interface Resource {
  name: string;
  description: string;
  max_minutes: number;
}

const RESOURCE_RE = /^[a-z0-9][a-z0-9-]{1,31}$/;

export function parseResourceName(raw: string | undefined): string {
  const s = (raw ?? '').trim().toLowerCase();
  if (!RESOURCE_RE.test(s)) throw new UserError('Resource names are 2–32 characters: a–z, 0–9 and -.');
  return s;
}

export function parseMinutes(raw: string | undefined, max = 480): number {
  const s = (raw ?? '').trim();
  const n = Number(s);
  if (!s || !Number.isInteger(n) || n < 5 || n > max) throw new UserError(`Minutes must be a whole number from 5 to ${max}.`);
  return n;
}

/** `/request <resource> <minutes> <reason…>` */
export function parseRequestArgs(args: string): { resource: string; minutes: number; reason: string } {
  const [res, min, ...rest] = args.trim().split(/\s+/);
  const resource = parseResourceName(res);
  const minutes = parseMinutes(min);
  const reason = rest.join(' ').trim();
  if (reason.length < 5 || reason.length > 300) throw new UserError('Give a reason of 5–300 characters: /request prod-ssh 30 deploy hotfix #212');
  return { resource, minutes, reason };
}

/** `/addresource <name> <max_minutes> <description…>` */
export function parseResourceArgs(args: string): { name: string; maxMinutes: number; description: string } {
  const [res, max, ...rest] = args.trim().split(/\s+/);
  const name = parseResourceName(res);
  const maxMinutes = parseMinutes(max);
  const description = rest.join(' ').trim();
  if (description.length < 3 || description.length > 200) throw new UserError('Give a description of 3–200 characters.');
  return { name, maxMinutes, description };
}

export function parseId(raw: string): number {
  const n = Number(raw.trim());
  if (!Number.isSafeInteger(n) || n <= 0) throw new UserError('Give the request number, e.g. /withdraw 12');
  return n;
}

export const adminIds = (raw: string | undefined): number[] =>
  [...new Set((raw ?? '').split(',').map((s) => Number(s.trim())).filter((n) => Number.isSafeInteger(n) && n > 0))];

// ---------------------------------------------------------------- audit

export async function audit(
  db: D1Database, at: number, actorId: number, action: string,
  extra: { requestId?: number; resource?: string; detail?: string } = {},
): Promise<void> {
  await db.prepare('INSERT INTO fe_audit (at, actor_id, action, request_id, resource, detail) VALUES (?, ?, ?, ?, ?, ?)')
    .bind(at, actorId, action, extra.requestId ?? null, extra.resource ?? null, extra.detail?.slice(0, 200) ?? null)
    .run();
}

// ---------------------------------------------------------------- resources

export async function getResource(db: D1Database, name: string): Promise<Resource | null> {
  return db.prepare('SELECT name, description, max_minutes FROM fe_resources WHERE name = ?').bind(name).first<Resource>();
}

export async function listResources(db: D1Database): Promise<Resource[]> {
  const { results } = await db.prepare('SELECT name, description, max_minutes FROM fe_resources ORDER BY name LIMIT 50').all<Resource>();
  return results;
}

// ---------------------------------------------------------------- requests

export async function getRequest(db: D1Database, id: number): Promise<AccessRequest | null> {
  return db.prepare('SELECT * FROM fe_requests WHERE id = ?').bind(id).first<AccessRequest>();
}

/**
 * Opens a request. Refused when the resource is unknown, the duration is over its cap, the user already
 * has one open or active on it, or there are not two admins other than the requester (four eyes, never two).
 */
export async function createRequest(
  db: D1Database, now: number, admins: number[], userId: number,
  input: { resource: string; minutes: number; reason: string },
): Promise<AccessRequest> {
  const res = await getResource(db, input.resource);
  if (!res) throw new UserError('Unknown resource. See /resources.');
  if (input.minutes > res.max_minutes) throw new UserError(`${res.name} allows at most ${res.max_minutes} minutes.`);
  if (admins.filter((a) => a !== userId).length < APPROVALS_NEEDED) {
    throw new UserError('Four-eyes needs at least two approvers other than you. Ask an owner to add admins.');
  }
  const open = await db.prepare(
    "SELECT id FROM fe_requests WHERE requester_id = ? AND resource = ? AND status IN ('pending', 'approved') AND (expires_at IS NULL OR expires_at > ?) LIMIT 1",
  ).bind(userId, input.resource, now).first<{ id: number }>();
  if (open) throw new UserError(`You already have request #${open.id} open or active on ${input.resource}.`);

  const row = await db.prepare(
    'INSERT INTO fe_requests (requester_id, resource, minutes, reason, created_at) VALUES (?, ?, ?, ?, ?) RETURNING *',
  ).bind(userId, input.resource, input.minutes, input.reason, now).first<AccessRequest>();
  if (!row) throw new Error('insert returned nothing');
  await audit(db, now, userId, 'request', { requestId: row.id, resource: row.resource, detail: `${row.minutes}m: ${row.reason}` });
  return row;
}

export type VoteResult =
  | { kind: 'recorded'; approvals: number; request: AccessRequest }
  | { kind: 'granted'; request: AccessRequest }
  | { kind: 'denied'; request: AccessRequest };

/**
 * One admin's vote. The requester can never vote on their own request, an admin votes once, a stale
 * request expires instead of being granted, and only the vote that moves the row out of `pending`
 * reports `granted` / `denied`.
 */
export async function vote(
  db: D1Database, now: number, admins: number[], approverId: number, requestId: number, decision: 'approve' | 'deny',
): Promise<VoteResult> {
  if (!admins.includes(approverId)) throw new UserError('Only approvers can vote.');
  const req = await getRequest(db, requestId);
  if (!req) throw new UserError('No such request.');
  if (req.requester_id === approverId) {
    await audit(db, now, approverId, 'self_vote_refused', { requestId, resource: req.resource });
    throw new UserError('You cannot approve or deny your own request.');
  }
  if (req.status !== 'pending') throw new UserError(`Request #${requestId} is already ${req.status}.`);
  if (now - req.created_at > PENDING_TTL_SEC) {
    await db.prepare("UPDATE fe_requests SET status = 'expired', decided_at = ? WHERE id = ? AND status = 'pending'").bind(now, requestId).run();
    await audit(db, now, approverId, 'expired_unanswered', { requestId, resource: req.resource });
    throw new UserError(`Request #${requestId} waited over an hour and has expired. Ask for a new one.`);
  }

  const inserted = await db.prepare(
    'INSERT INTO fe_votes (request_id, approver_id, decision, at) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING RETURNING request_id',
  ).bind(requestId, approverId, decision, now).first();
  if (!inserted) throw new UserError('You already voted on this request.');
  await audit(db, now, approverId, decision, { requestId, resource: req.resource });

  if (decision === 'deny') {
    const row = await db.prepare(
      "UPDATE fe_requests SET status = 'denied', decided_at = ? WHERE id = ? AND status = 'pending' RETURNING *",
    ).bind(now, requestId).first<AccessRequest>();
    if (!row) throw new UserError(`Request #${requestId} was decided a moment ago.`);
    return { kind: 'denied', request: row };
  }

  const count = await db.prepare(
    "SELECT COUNT(*) AS n FROM fe_votes WHERE request_id = ? AND decision = 'approve' AND approver_id != ?",
  ).bind(requestId, req.requester_id).first<{ n: number }>();
  const approvals = count?.n ?? 0;
  if (approvals < APPROVALS_NEEDED) return { kind: 'recorded', approvals, request: req };

  const granted = await db.prepare(
    "UPDATE fe_requests SET status = 'approved', decided_at = ?1, expires_at = ?1 + minutes * 60 WHERE id = ?2 AND status = 'pending' RETURNING *",
  ).bind(now, requestId).first<AccessRequest>();
  if (!granted) return { kind: 'recorded', approvals, request: req }; // the other approver's click won
  await audit(db, now, approverId, 'granted', { requestId, resource: req.resource, detail: `until ${granted.expires_at}` });
  return { kind: 'granted', request: granted };
}

export async function cancelRequest(db: D1Database, now: number, userId: number, requestId: number): Promise<AccessRequest> {
  const row = await db.prepare(
    "UPDATE fe_requests SET status = 'cancelled', decided_at = ? WHERE id = ? AND requester_id = ? AND status = 'pending' RETURNING *",
  ).bind(now, requestId, userId).first<AccessRequest>();
  if (!row) throw new UserError(`You have no pending request #${requestId}.`);
  await audit(db, now, userId, 'cancel', { requestId, resource: row.resource });
  return row;
}

/** Ends one active grant early (admin /revoke). */
export async function revokeRequest(db: D1Database, now: number, actorId: number, requestId: number, why: string): Promise<AccessRequest> {
  const row = await db.prepare(
    "UPDATE fe_requests SET status = 'revoked', expires_at = ? WHERE id = ? AND status = 'approved' AND expires_at > ? RETURNING *",
  ).bind(now, requestId, now).first<AccessRequest>();
  if (!row) throw new UserError(`Request #${requestId} is not an active grant.`);
  await audit(db, now, actorId, 'revoke', { requestId, resource: row.resource, detail: why });
  return row;
}

/** Panic: every active grant and every pending request of the user ends now. Returns what was cut. */
export async function panicRevokeAll(db: D1Database, now: number, userId: number, why: string): Promise<AccessRequest[]> {
  const { results } = await db.prepare(
    "UPDATE fe_requests SET status = CASE status WHEN 'approved' THEN 'revoked' ELSE 'cancelled' END, " +
    'expires_at = CASE status WHEN \'approved\' THEN ?1 ELSE expires_at END, decided_at = COALESCE(decided_at, ?1) ' +
    "WHERE requester_id = ?2 AND (status = 'pending' OR (status = 'approved' AND expires_at > ?1)) RETURNING *",
  ).bind(now, userId).all<AccessRequest>();
  await audit(db, now, userId, 'panic', { detail: `${why}; ended ${results.length}` });
  return results;
}

/** Ends a grant whose time is up. Returns the row only if this call ended it (send the notice once). */
export async function expireGrant(db: D1Database, now: number, requestId: number): Promise<AccessRequest | null> {
  const row = await db.prepare(
    "UPDATE fe_requests SET status = 'expired' WHERE id = ? AND status = 'approved' AND expires_at <= ? RETURNING *",
  ).bind(requestId, now).first<AccessRequest>();
  if (row) await audit(db, now, 0, 'expired', { requestId, resource: row.resource });
  return row;
}

export async function activeGrant(db: D1Database, now: number, userId: number, resource: string): Promise<AccessRequest | null> {
  return db.prepare(
    "SELECT * FROM fe_requests WHERE requester_id = ? AND resource = ? AND status = 'approved' AND expires_at > ? ORDER BY expires_at DESC LIMIT 1",
  ).bind(userId, resource, now).first<AccessRequest>();
}

export async function myRequests(db: D1Database, userId: number, limit = 10): Promise<AccessRequest[]> {
  const { results } = await db.prepare('SELECT * FROM fe_requests WHERE requester_id = ? ORDER BY id DESC LIMIT ?').bind(userId, limit).all<AccessRequest>();
  return results;
}

export async function pendingRequests(db: D1Database, now: number): Promise<AccessRequest[]> {
  const { results } = await db.prepare(
    "SELECT * FROM fe_requests WHERE status = 'pending' AND created_at > ? ORDER BY id LIMIT 20",
  ).bind(now - PENDING_TTL_SEC).all<AccessRequest>();
  return results;
}

/** Nightly safety net: grants whose expire task was lost, stale pending requests, old rows. */
export async function sweepExpired(db: D1Database, now: number): Promise<Record<string, number>> {
  const expired = await db.prepare(
    "UPDATE fe_requests SET status = 'expired' WHERE (status = 'approved' AND expires_at <= ?1) OR (status = 'pending' AND created_at <= ?2)",
  ).bind(now, now - PENDING_TTL_SEC).run();
  const [oldReq, oldVotes, oldSessions, oldAudit] = await db.batch([
    db.prepare("DELETE FROM fe_requests WHERE status NOT IN ('pending', 'approved') AND created_at < ?").bind(now - ROW_KEEP_SEC),
    db.prepare('DELETE FROM fe_votes WHERE at < ?').bind(now - ROW_KEEP_SEC),
    db.prepare('DELETE FROM fe_sessions WHERE at < ?').bind(now - ROW_KEEP_SEC),
    db.prepare('DELETE FROM fe_audit WHERE at < ?').bind(now - AUDIT_KEEP_SEC - 60),
  ]);
  return {
    expired: expired.meta.changes,
    requests: oldReq?.meta.changes ?? 0,
    votes: oldVotes?.meta.changes ?? 0,
    sessions: oldSessions?.meta.changes ?? 0,
    audit: oldAudit?.meta.changes ?? 0,
  };
}

// ---------------------------------------------------------------- signed events from your servers

export interface SessionEvent {
  nonce: string;
  user_id: number;
  resource: string;
  source: string;
}

const NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;
const SOURCE_RE = /^[A-Za-z0-9.:_ -]{1,64}$/;

export async function signEvent(secret: string, ts: number, body: string): Promise<string> {
  return hex(await hmacSha256(secret, `${ts}.${body}`));
}

/**
 * Checks `X-FE-Timestamp` / `X-FE-Signature` (hex HMAC-SHA256 of `<ts>.<raw body>`) in constant time.
 * No secret configured = the door is shut (fail closed).
 */
export async function verifySignature(secret: string | undefined, now: number, tsHeader: string | null, sigHeader: string | null, body: string): Promise<boolean> {
  if (!secret || secret.length < 32 || !tsHeader || !sigHeader) return false;
  const ts = Number(tsHeader);
  if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > EVENT_SKEW_SEC) return false;
  return safeEqual(await signEvent(secret, ts, body), sigHeader.toLowerCase());
}

export function parseSessionEvent(raw: unknown): SessionEvent {
  const o = (raw ?? {}) as Record<string, unknown>;
  const nonce = String(o.nonce ?? '');
  const userId = Number(o.user_id);
  const source = String(o.source ?? '');
  if (!NONCE_RE.test(nonce)) throw new UserError('nonce must be 16–64 url-safe characters');
  if (!Number.isSafeInteger(userId) || userId <= 0) throw new UserError('user_id must be a Telegram user id');
  if (!SOURCE_RE.test(source)) throw new UserError('source must be 1–64 characters (host, ip, client)');
  return { nonce, user_id: userId, resource: parseResourceName(String(o.resource ?? '')), source };
}

/** Records a session event once. `null` = this nonce was seen before (replay). */
export async function recordSession(db: D1Database, now: number, ev: SessionEvent): Promise<{ hadGrant: boolean } | null> {
  const grant = await activeGrant(db, now, ev.user_id, ev.resource);
  const row = await db.prepare(
    'INSERT INTO fe_sessions (nonce, user_id, resource, source, had_grant, at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING RETURNING nonce',
  ).bind(ev.nonce, ev.user_id, ev.resource, ev.source, grant ? 1 : 0, now).first();
  if (!row) return null;
  await audit(db, now, ev.user_id, grant ? 'session' : 'session_without_grant', { resource: ev.resource, detail: ev.source });
  return { hadGrant: Boolean(grant) };
}

/** The user answers a session alert. Only the session's own user may, and only once. */
export async function answerSession(db: D1Database, now: number, userId: number, nonce: string, answer: 'confirmed' | 'panic') {
  const row = await db.prepare(
    "UPDATE fe_sessions SET status = ? WHERE nonce = ? AND user_id = ? AND status = 'new' RETURNING resource, source",
  ).bind(answer, nonce, userId).first<{ resource: string; source: string }>();
  if (!row) throw new UserError('This alert was already answered, or it is not yours.');
  if (answer === 'confirmed') await audit(db, now, userId, 'session_confirmed', { resource: row.resource, detail: row.source });
  return row;
}

/** /forget: the user's requests, votes and sessions. Audit rows stay until their 90 days are up. */
export async function forgetUser(db: D1Database, userId: number): Promise<void> {
  await db.batch([
    db.prepare("DELETE FROM fe_requests WHERE requester_id = ? AND status NOT IN ('pending', 'approved')").bind(userId),
    db.prepare("UPDATE fe_requests SET status = 'cancelled' WHERE requester_id = ? AND status = 'pending'").bind(userId),
    db.prepare('DELETE FROM fe_sessions WHERE user_id = ?').bind(userId),
  ]);
}

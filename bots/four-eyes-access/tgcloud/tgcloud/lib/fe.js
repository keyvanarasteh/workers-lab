/**
 * four-eyes-access on Telegram Serverless: the same rules as the Workers half.
 * The SDK has no conditional UPDATE, so every "only once" step (one vote per approver, granting once)
 * is guarded by the atomic `kv.add` (set-if-absent) before the row is written.
 */
import { db, kv } from 'sdk';
import { desc, eq, lt } from 'sdk/db';
import { auditLog, requests, resources, votes } from '../schema.js';
import { ADMIN_KEY, normalizeIds } from './engine/admin.js';
import { UserError } from './engine/validate.js';

export const APPROVALS_NEEDED = 2;
export const PENDING_TTL_SEC = 60 * 60;
export const KEEP_SEC = 90 * 86_400;
export const nowSec = () => Math.floor(Date.now() / 1000);

const RESOURCE_RE = /^[a-z0-9][a-z0-9-]{1,31}$/;

export function parseResourceName(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  if (!RESOURCE_RE.test(s)) throw new UserError('Resource names are 2–32 characters: a–z, 0–9 and -.');
  return s;
}

export function parseMinutes(raw, max = 480) {
  const s = String(raw ?? '').trim();
  const n = Number(s);
  if (!s || !Number.isInteger(n) || n < 5 || n > max) throw new UserError(`Minutes must be a whole number from 5 to ${max}.`);
  return n;
}

export function parseRequestArgs(args) {
  const [res, min, ...rest] = String(args ?? '').trim().split(/\s+/);
  const resource = parseResourceName(res);
  const minutes = parseMinutes(min);
  const reason = rest.join(' ').trim();
  if (reason.length < 5 || reason.length > 300) throw new UserError('Give a reason of 5–300 characters: /request prod-ssh 30 deploy hotfix #212');
  return { resource, minutes, reason };
}

export function parseResourceArgs(args) {
  const [res, max, ...rest] = String(args ?? '').trim().split(/\s+/);
  const name = parseResourceName(res);
  const maxMinutes = parseMinutes(max);
  const description = rest.join(' ').trim();
  if (description.length < 3 || description.length > 200) throw new UserError('Give a description of 3–200 characters.');
  return { name, maxMinutes, description };
}

export function parseId(raw) {
  const n = Number(String(raw ?? '').trim());
  if (!Number.isSafeInteger(n) || n <= 0) throw new UserError('Give the request number, e.g. /withdraw 12');
  return n;
}

export const approvers = async () => normalizeIds(await kv.get(ADMIN_KEY));

let seq = 0;
export async function audit(at, actorId, action, { requestId = null, resource = null, detail = null } = {}) {
  seq = (seq + 1) % 1000;
  await db.insert(auditLog).values({
    key: `${Date.now()}-${seq}-${Math.random().toString(36).slice(2, 8)}`,
    at, actorId, action, requestId, resource, detail: detail === null ? null : String(detail).slice(0, 200),
  }).run();
}

export const getRequest = (id) => db.select().from(requests).where(eq(requests.id, id)).get();
export const listResources = () => db.select().from(resources).orderBy(desc(resources.createdAt)).limit(50).all();
const save = (row) => db.insert(requests).values(row).onConflictDoUpdate({
  target: requests.id, set: { status: row.status, decidedAt: row.decidedAt, expiresAt: row.expiresAt },
}).run();

export const isActive = (r, now) => r.status === 'approved' && (r.expiresAt ?? 0) > now;
const isOpen = (r, now) => r.status === 'pending' || isActive(r, now);

export const myRequests = async (userId, limit = 10) =>
  (await db.select().from(requests).where(eq(requests.requesterId, userId)).orderBy(desc(requests.id)).limit(limit).all());

export async function createRequest(now, admins, userId, input) {
  const res = await db.select().from(resources).where(eq(resources.name, input.resource)).get();
  if (!res) throw new UserError('Unknown resource. See /resources.');
  if (input.minutes > res.maxMinutes) throw new UserError(`${res.name} allows at most ${res.maxMinutes} minutes.`);
  if (admins.filter((a) => a !== userId).length < APPROVALS_NEEDED) {
    throw new UserError('Four-eyes needs at least two approvers other than you. Ask an owner to add admins.');
  }
  const open = (await myRequests(userId, 50)).find((r) => r.resource === input.resource && isOpen(r, now));
  if (open) throw new UserError(`You already have request #${open.id} open or active on ${input.resource}.`);

  let id = now * 10 + Math.floor(Math.random() * 10);
  while (await getRequest(id)) id += 1;
  const row = { id, requesterId: userId, ...input, status: 'pending', createdAt: now, decidedAt: null, expiresAt: null };
  await db.insert(requests).values(row).run();
  await audit(now, userId, 'request', { requestId: id, resource: input.resource, detail: `${input.minutes}m: ${input.reason}` });
  return row;
}

export async function vote(now, admins, approverId, requestId, decision) {
  if (!admins.includes(approverId)) throw new UserError('Only approvers can vote.');
  const req = await getRequest(requestId);
  if (!req) throw new UserError('No such request.');
  if (req.requesterId === approverId) {
    await audit(now, approverId, 'self_vote_refused', { requestId, resource: req.resource });
    throw new UserError('You cannot approve or deny your own request.');
  }
  if (req.status !== 'pending') throw new UserError(`Request #${requestId} is already ${req.status}.`);
  if (now - req.createdAt > PENDING_TTL_SEC) {
    await save({ ...req, status: 'expired', decidedAt: now });
    await audit(now, approverId, 'expired_unanswered', { requestId, resource: req.resource });
    throw new UserError(`Request #${requestId} waited over an hour and has expired. Ask for a new one.`);
  }
  if (!(await kv.add(`fe:vote:${requestId}:${approverId}`, 1, { ttl: KEEP_SEC }))) throw new UserError('You already voted on this request.');
  await db.insert(votes).values({ key: `${requestId}:${approverId}`, requestId, approverId, decision, at: now }).run();
  await audit(now, approverId, decision, { requestId, resource: req.resource });

  if (decision === 'deny') {
    if (!(await kv.add(`fe:decided:${requestId}`, 1, { ttl: KEEP_SEC }))) throw new UserError(`Request #${requestId} was decided a moment ago.`);
    const row = { ...req, status: 'denied', decidedAt: now };
    await save(row);
    return { kind: 'denied', request: row };
  }

  const all = await db.select().from(votes).where(eq(votes.requestId, requestId)).all();
  const approvals = new Set(all.filter((v) => v.decision === 'approve' && v.approverId !== req.requesterId).map((v) => v.approverId)).size;
  if (approvals < APPROVALS_NEEDED) return { kind: 'recorded', approvals, request: req };
  if (!(await kv.add(`fe:decided:${requestId}`, 1, { ttl: KEEP_SEC }))) return { kind: 'recorded', approvals, request: req };

  const row = { ...req, status: 'approved', decidedAt: now, expiresAt: now + req.minutes * 60 };
  await save(row);
  await audit(now, approverId, 'granted', { requestId, resource: req.resource, detail: `until ${row.expiresAt}` });
  return { kind: 'granted', request: row };
}

export async function withdraw(now, userId, requestId) {
  const req = await getRequest(requestId);
  if (!req || req.requesterId !== userId || req.status !== 'pending') throw new UserError(`You have no pending request #${requestId}.`);
  if (!(await kv.add(`fe:decided:${requestId}`, 1, { ttl: KEEP_SEC }))) throw new UserError(`Request #${requestId} was decided a moment ago.`);
  const row = { ...req, status: 'cancelled', decidedAt: now };
  await save(row);
  await audit(now, userId, 'cancel', { requestId, resource: req.resource });
  return row;
}

export async function revoke(now, actorId, requestId, why) {
  const req = await getRequest(requestId);
  if (!req || !isActive(req, now)) throw new UserError(`Request #${requestId} is not an active grant.`);
  const row = { ...req, status: 'revoked', expiresAt: now };
  await save(row);
  await audit(now, actorId, 'revoke', { requestId, resource: req.resource, detail: why });
  return row;
}

export async function panicRevokeAll(now, userId, why) {
  const ended = [];
  for (const r of await myRequests(userId, 100)) {
    if (isActive(r, now)) ended.push({ ...r, status: 'revoked', expiresAt: now });
    else if (r.status === 'pending') ended.push({ ...r, status: 'cancelled', decidedAt: now });
  }
  for (const row of ended) {
    if (row.status === 'cancelled') await kv.add(`fe:decided:${row.id}`, 1, { ttl: KEEP_SEC });
    await save(row);
  }
  await audit(now, userId, 'panic', { detail: `${why}; ended ${ended.length}` });
  return ended;
}

export async function expireGrant(now, requestId) {
  const req = await getRequest(requestId);
  if (!req || req.status !== 'approved' || (req.expiresAt ?? 0) > now) return null;
  const row = { ...req, status: 'expired' };
  await save(row);
  await audit(now, 0, 'expired', { requestId, resource: req.resource });
  return row;
}

export const pendingRequests = async (now) =>
  (await db.select().from(requests).where(eq(requests.status, 'pending')).limit(50).all())
    .filter((r) => now - r.createdAt <= PENDING_TTL_SEC).slice(0, 20);

export const recentAudit = (limit = 15) => db.select().from(auditLog).orderBy(desc(auditLog.at)).limit(limit).all();

/** /forget: the user's finished requests go, a pending one is cancelled. Audit rows stay for their 90 days. */
export async function forgetUser(userId) {
  const now = nowSec();
  for (const r of await myRequests(userId, 500)) {
    if (r.status === 'pending') await save({ ...r, status: 'cancelled', decidedAt: now });
    else if (!isActive(r, now)) await db.delete(requests).where(eq(requests.id, r.id)).run();
  }
}

export async function cleanupOld(now) {
  const cutoff = now - KEEP_SEC;
  await db.delete(auditLog).where(lt(auditLog.at, cutoff)).run();
  await db.delete(votes).where(lt(votes.at, cutoff)).run();
  for (const r of await db.select().from(requests).where(lt(requests.createdAt, cutoff)).limit(500).all()) {
    if (r.status !== 'pending' && !isActive(r, now)) await db.delete(requests).where(eq(requests.id, r.id)).run();
  }
}

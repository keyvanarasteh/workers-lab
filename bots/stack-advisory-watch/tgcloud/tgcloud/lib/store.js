import { db } from 'sdk';
import { desc, eq, lt } from 'sdk/db';
import { auditLog, engagements, findings, kevIds, scope, stack } from '../schema.js';
import { UserError } from './engine/validate.js';
import { inScope, KEEP_SEC, MAX_STACK, nowSec, relevance } from './advisory.js';

let seq = 0;
export async function audit(at, actorId, engagement, action, target = null) {
  seq = (seq + 1) % 1000;
  await db.insert(auditLog).values({
    key: `${Date.now()}-${seq}-${Math.random().toString(36).slice(2, 8)}`,
    at, actorId, engagement, action, target: target === null ? null : String(target).slice(0, 200),
  }).run();
}

export const getEngagement = (slug) => db.select().from(engagements).where(eq(engagements.slug, slug)).get();

export async function requireEngagement(slug) {
  const e = await getEngagement(slug);
  if (!e) throw new UserError('No such engagement. See /engagements.');
  return e;
}

export const scopeOf = (slug) => db.select().from(scope).where(eq(scope.engagement, slug)).limit(200).all();
export const stackOf = (slug) => db.select().from(stack).where(eq(stack.engagement, slug)).limit(MAX_STACK).all();

export async function addComponent(now, actorId, slug, c) {
  if (!inScope(c.asset, await scopeOf(slug))) {
    await audit(now, actorId, slug, 'stack_refused_out_of_scope', c.asset);
    throw new UserError(`${c.asset} is not in this engagement's scope. Add it with /scope first.`);
  }
  const current = await stackOf(slug);
  const same = current.find((x) => x.asset === c.asset && x.ecosystem === c.ecosystem && x.pkg === c.pkg && x.version === c.version);
  if (same) return same.id;
  if (current.length >= MAX_STACK) throw new UserError(`An engagement holds at most ${MAX_STACK} components.`);
  let id = now * 10 + Math.floor(Math.random() * 10);
  while (await db.select().from(stack).where(eq(stack.id, id)).get()) id += 1;
  await db.insert(stack).values({ id, engagement: slug, ...c, addedBy: actorId, addedAt: now }).run();
  await audit(now, actorId, slug, 'stack_add', `${c.asset} ${c.ecosystem}/${c.pkg}@${c.version}`);
  return id;
}

/** Components a scan may look at: still in scope now (scope can shrink after a component was added). */
export async function scannable(slug) {
  const entries = await scopeOf(slug);
  if (!entries.length) return [];
  return (await stackOf(slug)).filter((c) => inScope(c.asset, entries));
}

export async function knownPairs(slug) {
  const rows = await db.select().from(findings).where(eq(findings.engagement, slug)).limit(5000).all();
  return new Set(rows.map((r) => r.pair));
}

export async function isKev(ids) {
  for (const id of ids.filter((x) => /^CVE-\d{4}-\d{4,7}$/.test(x)).slice(0, 10)) {
    if (await db.select().from(kevIds).where(eq(kevIds.cve, id)).get()) return true;
  }
  return false;
}

/** Stores a finding once; returns it only when new (one alert per advisory per component). */
export async function storeFinding(now, slug, comp, adv, kev) {
  const pair = `${slug}|${comp.id}|${adv.id}`;
  if (await db.select().from(findings).where(eq(findings.pair, pair)).get()) return null;
  let id = now * 100 + Math.floor(Math.random() * 100);
  while (await db.select().from(findings).where(eq(findings.id, id)).get()) id += 1;
  const row = {
    id, pair, engagement: slug, componentId: comp.id, vulnId: adv.id, aliases: adv.aliases.join(' '), summary: adv.summary,
    severity: adv.severity, kev: kev ? 1 : 0, poc: adv.poc ? 1 : 0, score: relevance({ severity: adv.severity, kev, poc: adv.poc }, comp.tier),
    status: 'new', firstSeen: now, updatedAt: now,
  };
  await db.insert(findings).values(row).run();
  return row;
}

export async function topFindings(slug, limit = 10) {
  const comps = new Map((await stackOf(slug)).map((c) => [c.id, c]));
  const rows = await db.select().from(findings).where(eq(findings.engagement, slug)).orderBy(desc(findings.score)).limit(500).all();
  return rows.filter((f) => (f.status === 'new' || f.status === 'ack') && comps.has(f.componentId)).slice(0, limit)
    .map((f) => ({ ...f, ...pick(comps.get(f.componentId)) }));
}
const pick = (c) => ({ asset: c.asset, ecosystem: c.ecosystem, pkg: c.pkg, version: c.version, tier: c.tier });

export async function setFindingStatus(now, actorId, id, status) {
  const f = await db.select().from(findings).where(eq(findings.id, id)).get();
  if (!f) throw new UserError('That finding no longer exists.');
  await db.insert(findings).values({ ...f, status, updatedAt: now }).onConflictDoUpdate({ target: findings.id, set: { status, updatedAt: now } }).run();
  await audit(now, actorId, f.engagement, `finding_${status}`, f.vulnId);
  return f;
}

export async function deleteEngagement(slug) {
  await db.delete(findings).where(eq(findings.engagement, slug)).run();
  await db.delete(stack).where(eq(stack.engagement, slug)).run();
  await db.delete(scope).where(eq(scope.engagement, slug)).run();
  await db.delete(engagements).where(eq(engagements.slug, slug)).run();
}

/** /forget: the engagements this user created, with everything in them; their audit rows go too. */
export async function forgetUser(userId) {
  for (const e of await db.select().from(engagements).where(eq(engagements.createdBy, userId)).limit(100).all()) await deleteEngagement(e.slug);
  await db.delete(auditLog).where(eq(auditLog.actorId, userId)).run();
}

export async function retention(now = nowSec()) {
  await db.delete(findings).where(lt(findings.updatedAt, now - KEEP_SEC)).run();
  await db.delete(auditLog).where(lt(auditLog.at, now - KEEP_SEC)).run();
}

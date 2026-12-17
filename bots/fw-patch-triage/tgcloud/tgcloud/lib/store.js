/**
 * Data access for FW Patch Triage. `sdk/db` here has select / insert (with upsert) / delete and one
 * condition per query, so a status change is an upsert of the whole row and extra filters run in code.
 */
import { db } from 'sdk';
import { desc, eq, inArray } from 'sdk/db';
import { advisories, assets, events, findings, settings } from '../schema.js';
import { DEFAULT_MIN_CVSS, matches, newId, parseAssetArgs, today } from './triage.js';

export const MAX_ASSETS = 50;
export const now = () => Math.floor(Date.now() / 1000);

export async function audit(chatId, actor, action, target) {
  await db.insert(events).values({ id: newId(12), chatId, actor: actor ?? null, action, target: String(target).slice(0, 80), at: now() }).run();
}

export const latestAdvisories = (limit = 15) => db.select().from(advisories).orderBy(desc(advisories.added)).limit(limit).all();
export const advisoryById = (cveId) => db.select().from(advisories).where(eq(advisories.cveId, cveId)).get();
export const chatAssets = (chatId) => db.select().from(assets).where(eq(assets.chatId, chatId)).all();

export async function minCvssOf(chatId) {
  const row = await db.select().from(settings).where(eq(settings.chatId, chatId)).get();
  return row ? row.minCvss : DEFAULT_MIN_CVSS;
}

/** Open findings for every asset of a vendor that matches; returns the new findings. */
export async function openFindings(adv, assetList, alerted) {
  const created = [];
  for (const asset of assetList.filter((a) => matches(a, adv))) {
    const id = `${asset.id}:${adv.cveId}`;
    if (await db.select().from(findings).where(eq(findings.id, id)).get()) continue;
    const row = { id, chatId: asset.chatId, assetId: asset.id, cveId: adv.cveId, status: 'open', alerted, updatedBy: null, updatedAt: now() };
    await db.insert(findings).values(row).run();
    created.push(row);
  }
  return created;
}

export async function addAsset(chatId, actor, args) {
  const input = parseAssetArgs(args);
  if ((await db.$count(assets, eq(assets.chatId, chatId))) >= MAX_ASSETS) return { limit: true };
  const id = newId(9);
  const asset = { id, chatId, ...input, createdBy: actor ?? null, createdAt: now() };
  await db.insert(assets).values(asset).run();
  const known = await db.select().from(advisories).where(eq(advisories.vendor, input.vendor)).all();
  let matched = 0;
  for (const adv of known) matched += (await openFindings(adv, [asset], 1)).length;
  await audit(chatId, actor, 'asset.add', `${id} ${input.vendor} ${input.product}`);
  return { limit: false, id, input, matched };
}

export async function deleteAsset(chatId, actor, id) {
  const asset = await db.select().from(assets).where(eq(assets.id, id)).get();
  if (!asset || asset.chatId !== chatId) return false; // another chat's asset: refuse
  await db.delete(findings).where(eq(findings.assetId, id)).run();
  await db.delete(assets).where(eq(assets.id, id)).run();
  await audit(chatId, actor, 'asset.delete', id);
  return true;
}

/** Joins findings with their asset and advisory (`{ finding, asset, adv }`). */
export async function view(rows) {
  if (!rows.length) return [];
  const assetRows = await db.select().from(assets).where(inArray(assets.id, [...new Set(rows.map((f) => f.assetId))])).all();
  const advRows = await db.select().from(advisories).where(inArray(advisories.cveId, [...new Set(rows.map((f) => f.cveId))])).all();
  const a = new Map(assetRows.map((r) => [r.id, r]));
  const v = new Map(advRows.map((r) => [r.cveId, r]));
  return rows.filter((f) => a.has(f.assetId) && v.has(f.cveId)).map((finding) => ({ finding, asset: a.get(finding.assetId), adv: v.get(finding.cveId) }));
}

export async function setStatus(chatId, actor, findingId, status) {
  const row = await db.select().from(findings).where(eq(findings.id, findingId)).get();
  if (!row || row.chatId !== chatId) return null; // a forged or foreign button changes nothing
  const set = { status, updatedBy: actor ?? null, updatedAt: now() };
  await db.insert(findings).values({ ...row, ...set }).onConflictDoUpdate({ target: findings.id, set }).run();
  await audit(chatId, actor, `finding.${status}`, findingId);
  return (await view([{ ...row, ...set }]))[0] ?? null;
}

export async function markAlerted(row) {
  await db.insert(findings).values({ ...row, alerted: 1 }).onConflictDoUpdate({ target: findings.id, set: { alerted: 1 } }).run();
}

export async function patchStats(chatId) {
  const rows = await db.select().from(findings).where(eq(findings.chatId, chatId)).all();
  const counts = { open: 0, ack: 0, patched: 0, na: 0, overdue: 0 };
  for (const r of rows) counts[r.status] = (counts[r.status] ?? 0) + 1;
  const active = rows.filter((r) => r.status === 'open' || r.status === 'ack');
  const d = today();
  for (const { adv } of await view(active)) if (adv.dueDate && adv.dueDate < d) counts.overdue++;
  return counts;
}

/** /forget: the user's private-chat data goes; in team chats their id is removed from every row. */
export async function forgetUser(userId) {
  for (const t of [findings, assets, events]) await db.delete(t).where(eq(t.chatId, userId)).run();
  await db.delete(settings).where(eq(settings.chatId, userId)).run();
  for (const row of await db.select().from(assets).where(eq(assets.createdBy, userId)).all()) {
    await db.insert(assets).values({ ...row, createdBy: null }).onConflictDoUpdate({ target: assets.id, set: { createdBy: null } }).run();
  }
  for (const row of await db.select().from(findings).where(eq(findings.updatedBy, userId)).all()) {
    await db.insert(findings).values({ ...row, updatedBy: null }).onConflictDoUpdate({ target: findings.id, set: { updatedBy: null } }).run();
  }
  for (const row of await db.select().from(events).where(eq(events.actor, userId)).all()) {
    await db.insert(events).values({ ...row, actor: null }).onConflictDoUpdate({ target: events.id, set: { actor: null } }).run();
  }
}

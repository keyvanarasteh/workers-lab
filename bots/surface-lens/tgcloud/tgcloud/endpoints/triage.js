import { db, EndpointError } from 'sdk';
import { eq } from 'sdk/db';
import { slFindings } from '../schema.js';
import { isAdmin } from '../lib/engine/admin.js';
import { recordAuditLog } from '../lib/config.js';

export default async function (input = {}, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) throw new EndpointError('Admins only.');
  const id = String(input.id ?? '').trim();
  const status = String(input.status ?? '').trim();
  if (!id || !['open', 'confirmed', 'fp', 'resolved'].includes(status)) {
    throw new EndpointError('Valid finding id and status required.');
  }
  const existing = await db.select().from(slFindings).where(eq(slFindings.id, id)).get();
  if (!existing) throw new EndpointError('Finding not found.');
  await db
    .insert(slFindings)
    .values({ ...existing, status, updatedAt: Math.floor(Date.now() / 1000) })
    .onConflictDoUpdate({ target: slFindings.id, set: { status, updatedAt: Math.floor(Date.now() / 1000) } })
    .run();
  await recordAuditLog(userId, 'triage', `finding:${id}`, 'ALLOW', `status=${status}`);
  return { ok: true, id, status };
}

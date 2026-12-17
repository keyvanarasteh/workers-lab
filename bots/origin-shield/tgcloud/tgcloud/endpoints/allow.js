import { db, EndpointError } from 'sdk';
import { eq } from 'sdk/db';
import { osDomains } from '../schema.js';
import { isAdmin } from '../lib/engine/admin.js';
import { normalizeDomain } from '../lib/analyzer.js';
import { recordAuditLog } from '../lib/config.js';

export default async function (input = {}, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) throw new EndpointError('Admins only.');
  let domain;
  try {
    domain = normalizeDomain(input.domain);
  } catch (err) {
    throw new EndpointError(err.message);
  }
  const now = Math.floor(Date.now() / 1000);
  if (input.action === 'add') {
    await db
      .insert(osDomains)
      .values({ domain, addedBy: userId, lastScore: null, lastGrade: null, mutedUntil: 0, createdAt: now, updatedAt: now })
      .onConflictDoUpdate({ target: osDomains.domain, set: { updatedAt: now } })
      .run();
    await recordAuditLog(userId, 'allow_add', domain, 'ALLOW', 'Added via Mini App');
    return { ok: true, domain };
  }
  if (input.action === 'remove') {
    await db.delete(osDomains).where(eq(osDomains.domain, domain)).run();
    await recordAuditLog(userId, 'allow_remove', domain, 'ALLOW', 'Removed via Mini App');
    return { ok: true, domain };
  }
  throw new EndpointError('Action must be add or remove.');
}

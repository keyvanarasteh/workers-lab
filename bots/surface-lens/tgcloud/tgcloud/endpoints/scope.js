import { db, EndpointError } from 'sdk';
import { eq } from 'sdk/db';
import { slScope } from '../schema.js';
import { isAdmin } from '../lib/engine/admin.js';
import { normalizeScopeEntry } from '../lib/analyzer.js';
import { recordAuditLog } from '../lib/config.js';

export default async function (input = {}, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) throw new EndpointError('Admins only.');
  let parsed;
  try {
    parsed = normalizeScopeEntry(input.entry);
  } catch (err) {
    throw new EndpointError(err.message);
  }
  const now = Math.floor(Date.now() / 1000);
  if (input.action === 'add') {
    await db
      .insert(slScope)
      .values({ entry: parsed.entry, kind: parsed.kind, addedBy: userId, lastScore: null, createdAt: now, updatedAt: now })
      .onConflictDoUpdate({ target: slScope.entry, set: { updatedAt: now } })
      .run();
    await recordAuditLog(userId, 'scope_add', parsed.entry, 'ALLOW', `kind=${parsed.kind}`);
    return { ok: true, entry: parsed.entry, kind: parsed.kind };
  }
  if (input.action === 'remove') {
    await db.delete(slScope).where(eq(slScope.entry, parsed.entry)).run();
    await recordAuditLog(userId, 'scope_remove', parsed.entry, 'ALLOW', 'Removed via Mini App');
    return { ok: true, entry: parsed.entry };
  }
  throw new EndpointError('Action must be add or remove.');
}

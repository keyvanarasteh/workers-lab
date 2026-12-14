import { db, EndpointError } from 'sdk';
import { desc } from 'sdk/db';
import { slAuditLog, slFindings, slScope } from '../schema.js';
import { isAdmin } from '../lib/engine/admin.js';

export default async function (_input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) throw new EndpointError('Admins only.');
  const [scope, findings, logs] = await Promise.all([
    db.select().from(slScope).limit(50).all(),
    db.select().from(slFindings).orderBy(desc(slFindings.createdAt)).limit(25).all(),
    db.select().from(slAuditLog).orderBy(desc(slAuditLog.createdAt)).limit(20).all(),
  ]);
  return { scope, findings, logs };
}

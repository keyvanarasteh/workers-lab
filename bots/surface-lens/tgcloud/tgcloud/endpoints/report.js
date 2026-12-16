import { db, EndpointError } from 'sdk';
import { desc, eq } from 'sdk/db';
import { slFindings, slSnapshots } from '../schema.js';
import { isAdmin } from '../lib/engine/admin.js';
import { buildFindingReportMarkdown } from '../lib/analyzer.js';
import { assertInScope } from '../lib/config.js';

export default async function (input = {}, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) throw new EndpointError('Admins only.');
  const target = String(input.target ?? '').trim().toLowerCase();
  try {
    await assertInScope(userId, 'report', target);
  } catch (err) {
    throw new EndpointError(err.message);
  }
  const snap = await db.select().from(slSnapshots).where(eq(slSnapshots.target, target)).orderBy(desc(slSnapshots.createdAt)).limit(1).get();
  const findings = await db.select().from(slFindings).where(eq(slFindings.target, target)).orderBy(desc(slFindings.createdAt)).limit(30).all();
  return { target, markdown: buildFindingReportMarkdown(target, snap?.score ?? 100, snap?.grade ?? 'A', findings) };
}

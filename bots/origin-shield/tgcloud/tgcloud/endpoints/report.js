import { db, EndpointError } from 'sdk';
import { desc, eq } from 'sdk/db';
import { osAudits } from '../schema.js';
import { isAdmin } from '../lib/engine/admin.js';
import { buildPostureMarkdown } from '../lib/analyzer.js';
import { getActiveCidrs, requireAllowListed } from '../lib/config.js';

export default async function (input = {}, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) throw new EndpointError('Admins only.');
  try {
    const row = await requireAllowListed(userId, 'report', input.domain);
    const latest = await db.select().from(osAudits).where(eq(osAudits.domain, row.domain)).orderBy(desc(osAudits.createdAt)).limit(1).get();
    if (!latest) throw new EndpointError('No audit found for this domain yet.');
    const cidrs = await getActiveCidrs();
    const markdown = buildPostureMarkdown(
      { domain: latest.domain, score: latest.score, grade: latest.grade, cloaked: latest.cloaked === 1, findings: JSON.parse(latest.findingsJson) },
      cidrs.fingerprint,
    );
    return { domain: row.domain, markdown };
  } catch (err) {
    throw new EndpointError(err.message);
  }
}

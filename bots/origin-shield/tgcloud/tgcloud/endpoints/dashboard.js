import { db, EndpointError } from 'sdk';
import { desc } from 'sdk/db';
import { osAuditLog, osAudits, osDomains } from '../schema.js';
import { isAdmin } from '../lib/engine/admin.js';
import { getActiveCidrs } from '../lib/config.js';

export default async function (_input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) throw new EndpointError('Admins only.');
  const [domains, audits, cidr, logs] = await Promise.all([
    db.select().from(osDomains).limit(30).all(),
    db.select().from(osAudits).orderBy(desc(osAudits.createdAt)).limit(15).all(),
    getActiveCidrs(),
    db.select().from(osAuditLog).orderBy(desc(osAuditLog.createdAt)).limit(15).all(),
  ]);
  return {
    domains,
    audits: audits.map((a) => ({ ...a, findings: JSON.parse(a.findingsJson) })),
    cidr: { sha256: cidr.fingerprint, ipv4Count: cidr.ipv4.length, ipv6Count: cidr.ipv6.length, fetchedAt: cidr.fetchedAt },
    logs,
  };
}

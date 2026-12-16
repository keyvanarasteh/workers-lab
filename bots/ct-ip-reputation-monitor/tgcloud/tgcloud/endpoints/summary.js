import { db } from 'sdk';
import { desc, eq } from 'sdk/db';
import { ctDomains, ctIpLookups, ctSubdomains } from '../schema.js';
import { requireAdmin } from '../lib/engine/admin.js';

export default async function summary(_input, ctx) {
  const userId = ctx?.initData?.user?.id;\n  const chatId = ctx?.initData?.chat?.id ?? userId;
  if (!userId) return { error: 'Unauthorized' };
  await requireAdmin(userId);

  const domains = await db.select().from(ctDomains).where(eq(ctDomains.chatId, chatId)).all();
  const subdomains = await db.select().from(ctSubdomains).where(eq(ctSubdomains.chatId, chatId)).orderBy(desc(ctSubdomains.firstSeenAt)).limit(25).all();
  const lookups = await db.select().from(ctIpLookups).where(eq(ctIpLookups.userId, userId)).orderBy(desc(ctIpLookups.createdAt)).limit(15).all();

  return {
    domains: domains.map((d) => ({ rootDomain: d.rootDomain })),
    subdomains: subdomains.map((s) => ({ subdomain: s.subdomain, rootDomain: s.rootDomain, status: s.status })),
    lookups: lookups.map((l) => ({ ip: l.ip, version: l.version, verdict: l.verdict, org: l.org, country: l.country })),
  };
}

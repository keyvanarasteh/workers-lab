import { db } from 'sdk';
import { eq } from 'sdk/db';
import { findings, scopes } from '../schema.js';

export default async function getScopeSummary(_input, { initData }) {
  const userId = initData?.user?.id;
  if (!userId) return { scopes: [], findings: [] };
  const [userScopes, userFindings] = await Promise.all([
    db.select().from(scopes).where(eq(scopes.userId, userId)).all(),
    db.select().from(findings).where(eq(findings.userId, userId)).all(),
  ]);
  return { scopes: userScopes, findings: userFindings };
}

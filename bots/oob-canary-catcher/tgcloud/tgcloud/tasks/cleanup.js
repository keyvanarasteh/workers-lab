import { db } from 'sdk';
import { lt } from 'sdk/db';
import { oobAudit, oobHits, oobScopes, oobTokens } from '../schema.js';

const RETENTION_SEC = 7 * 86_400;

export default async function cleanup() {
  const now = Math.floor(Date.now() / 1000);
  const cutoff = now - RETENTION_SEC;
  await db.delete(oobHits).where(lt(oobHits.createdAt, cutoff)).run();
  await db.delete(oobTokens).where(lt(oobTokens.expiresAt, now)).run();
  await db.delete(oobAudit).where(lt(oobAudit.createdAt, cutoff)).run();
  await db.delete(oobScopes).where(lt(oobScopes.createdAt, cutoff)).run();
}

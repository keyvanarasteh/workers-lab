import { db } from 'sdk';
import { lt } from 'sdk/db';
import { osAuditLog, osAudits } from '../schema.js';

const RETENTION_SEC = 30 * 86_400;

export default async function () {
  const cutoff = Math.floor(Date.now() / 1000) - RETENTION_SEC;
  await db.delete(osAudits).where(lt(osAudits.createdAt, cutoff)).run();
  await db.delete(osAuditLog).where(lt(osAuditLog.createdAt, cutoff)).run();
}

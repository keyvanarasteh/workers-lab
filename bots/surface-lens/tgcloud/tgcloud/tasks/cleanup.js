import { db } from 'sdk';
import { lt } from 'sdk/db';
import { slAuditLog, slFindings, slSnapshots } from '../schema.js';

const RETENTION_SEC = 30 * 86_400;

export default async function () {
  const cutoff = Math.floor(Date.now() / 1000) - RETENTION_SEC;
  await db.delete(slSnapshots).where(lt(slSnapshots.createdAt, cutoff)).run();
  await db.delete(slFindings).where(lt(slFindings.createdAt, cutoff)).run();
  await db.delete(slAuditLog).where(lt(slAuditLog.createdAt, cutoff)).run();
}

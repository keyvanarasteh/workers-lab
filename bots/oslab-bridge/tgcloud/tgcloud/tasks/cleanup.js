import { db } from 'sdk';
import { lt } from 'sdk/db';
import { auditLogs, runs } from '../schema.js';

const RETENTION_SEC = 14 * 86_400;

export default async function cleanup() {
  const cutoff = Math.floor(Date.now() / 1000) - RETENTION_SEC;
  await db.delete(runs).where(lt(runs.createdAt, cutoff)).run();
  await db.delete(auditLogs).where(lt(auditLogs.createdAt, cutoff)).run();
}

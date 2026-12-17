import { db } from 'sdk';
import { lt } from 'sdk/db';
import { attackEdges, auditLogs } from '../schema.js';

const RETENTION_SEC = 30 * 86_400;

export default async function cleanup() {
  const cutoff = Math.floor(Date.now() / 1000) - RETENTION_SEC;
  await db.delete(attackEdges).where(lt(attackEdges.createdAt, cutoff)).run();
  await db.delete(auditLogs).where(lt(auditLogs.createdAt, cutoff)).run();
  return { ok: true, cutoff };
}

import { db } from 'sdk';
import { lt } from 'sdk/db';
import { ctIpLookups } from '../schema.js';

const RETENTION_SEC = 7 * 86_400;

export default async function cleanup() {
  const cutoff = Math.floor(Date.now() / 1000) - RETENTION_SEC;
  await db.delete(ctIpLookups).where(lt(ctIpLookups.createdAt, cutoff)).run();
}

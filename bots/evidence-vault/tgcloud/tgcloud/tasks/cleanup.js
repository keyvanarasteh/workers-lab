import { db } from 'sdk';
import { lt } from 'sdk/db';
import { audit, custody, items, transfers } from '../schema.js';

const KEEP_SEC = 90 * 86_400;

// Daily retention: evidence, its chain and audit rows older than 90 days; expired transfer requests.
export default async function () {
  const now = Math.floor(Date.now() / 1000);
  const before = now - KEEP_SEC;
  await db.delete(custody).where(lt(custody.at, before)).run();
  await db.delete(items).where(lt(items.createdAt, before)).run();
  await db.delete(audit).where(lt(audit.at, before)).run();
  await db.delete(transfers).where(lt(transfers.expiresAt, now)).run();
}

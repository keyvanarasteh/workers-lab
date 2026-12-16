import { db } from 'sdk';
import { lt } from 'sdk/db';
import { audit, bans, reports } from '../schema.js';
import { nowSec } from '../lib/fleet.js';

const KEEP_30D_SEC = 30 * 86_400;

export default async function () {
  const now = nowSec();
  const cutoff = now - KEEP_30D_SEC;
  await db.delete(bans).where(lt(bans.expiresAt, now)).run();
  await db.delete(reports).where(lt(reports.createdAt, cutoff)).run();
  await db.delete(audit).where(lt(audit.createdAt, cutoff)).run();
}

import { db } from 'sdk';
import { lt } from 'sdk/db';
import { firewallChecks, users } from '../schema.js';

const KEEP_USERS_SEC = 180 * 86_400;
const KEEP_CHECKS_SEC = 90 * 86_400;

export default async function () {
  const now = Math.floor(Date.now() / 1000);
  await db.delete(users).where(lt(users.seenAt, now - KEEP_USERS_SEC)).run();
  await db.delete(firewallChecks).where(lt(firewallChecks.createdAt, now - KEEP_CHECKS_SEC)).run();
}

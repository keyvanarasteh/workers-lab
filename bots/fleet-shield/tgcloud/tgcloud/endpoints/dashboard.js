import { db } from 'sdk';
import { asc } from 'sdk/db';
import { allowlist, servers } from '../schema.js';
import { isAdmin } from '../lib/engine/admin.js';
import { rateLimit } from '../lib/engine/ratelimit.js';
import { UserError } from '../lib/engine/validate.js';
import { getActiveBans, getPendingCandidates, nowSec } from '../lib/fleet.js';

export default async function (_input, ctx) {
  const userId = ctx.initData.user.id;
  if (!(await rateLimit(`ep:dash:${userId}`, 30, 60))) throw new UserError('Too many requests.');

  const now = nowSec();
  const [admin, activeBans, candidates, allowRows, serverRows] = await Promise.all([
    isAdmin(userId),
    getActiveBans(now),
    getPendingCandidates(now),
    db.select().from(allowlist).all(),
    db.select().from(servers).orderBy(asc(servers.name)).all(),
  ]);

  return {
    ok: true,
    isAdmin: admin,
    now,
    stats: {
      servers: serverRows.length,
      activeBans: activeBans.length,
      pending: candidates.length,
      allowlist: allowRows.length,
    },
    bans: activeBans.slice(0, 25),
    candidates: candidates.slice(0, 20),
    allowlist: allowRows,
    servers: serverRows,
  };
}

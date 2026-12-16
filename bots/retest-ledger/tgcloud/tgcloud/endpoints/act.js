import { db } from 'sdk';
import { eq } from 'sdk/db';
import { findings } from '../schema.js';
import { requireAdmin } from '../lib/engine/admin.js';
import { rateLimit } from '../lib/engine/ratelimit.js';
import { UserError } from '../lib/engine/validate.js';
import { buildAttestation, runPassiveProbe } from '../lib/ledger.js';

export default async function (input = {}, ctx) {
  const userId = ctx.initData.user.id;
  if (!(await rateLimit(`ep:act:${userId}`, 20, 60))) throw new UserError('Too many requests.');
  await requireAdmin(userId);

  const action = String(input.action ?? '');
  const id = String(input.id ?? '').trim();
  if (!id) throw new UserError('Finding id is required.');

  const finding = await db.select().from(findings).where(eq(findings.id, id)).get();
  if (!finding) throw new UserError(`Finding ${id} was not found.`);

  if (action === 'retest') return { ok: true, ...(await runPassiveProbe(finding, userId)) };
  if (action === 'attest') return { ok: true, ...(await buildAttestation(finding, userId)) };
  throw new UserError('Unknown action.');
}

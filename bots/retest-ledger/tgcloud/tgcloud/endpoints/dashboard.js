import { requireAdmin } from '../lib/engine/admin.js';
import { rateLimit } from '../lib/engine/ratelimit.js';
import { UserError } from '../lib/engine/validate.js';
import { listFindings, listScope } from '../lib/ledger.js';

export default async function (_input, ctx) {
  const userId = ctx.initData.user.id;
  if (!(await rateLimit(`ep:dash:${userId}`, 30, 60))) throw new UserError('Too many requests.');
  await requireAdmin(userId);

  const [scopeRows, findingRows] = await Promise.all([listScope(), listFindings()]);
  return {
    ok: true,
    scope: scopeRows,
    findings: findingRows.slice(0, 30),
  };
}

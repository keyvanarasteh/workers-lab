import { requireAdmin } from '../lib/engine/admin.js';
import { UserError } from '../lib/engine/validate.js';
import { createChangeRequest } from '../lib/store.js';

export default async function (input, ctx) {
  const userId = ctx?.initData?.user?.id;
  await requireAdmin(userId);
  const raw = String(input?.rule ?? '').trim();
  if (!raw) throw new UserError('Provide a rule specification.');
  const res = await createChangeRequest(userId, userId, raw);
  return {
    id: res.id,
    riskScore: res.lint.riskScore,
    severity: res.lint.severity,
    requiredApprovals: res.lint.requiredApprovals,
    findings: res.lint.findings,
    ruleHash: res.ruleHash,
  };
}

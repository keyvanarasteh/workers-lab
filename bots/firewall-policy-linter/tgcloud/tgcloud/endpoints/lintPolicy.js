import { db } from 'sdk';
import { firewallChecks } from '../schema.js';
import { lintFirewallPolicy } from '../lib/linter.js';

export default async function (input, ctx) {
  const userId = ctx.initData.user.id;
  const rules = String(input?.rules ?? '');
  const report = lintFirewallPolicy(rules);
  await db.insert(firewallChecks).values({
    userId,
    engine: report.engine,
    riskScore: report.riskScore,
    severity: report.severity,
    summary: rules.trim().slice(0, 200),
    createdAt: Math.floor(Date.now() / 1000),
  }).run();
  return report;
}

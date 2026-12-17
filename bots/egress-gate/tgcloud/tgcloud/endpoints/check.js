import { EndpointError } from 'sdk';
import { runEgressCheck, sanitizeClientId } from '../lib/config.js';

export default async function (input, ctx) {
  const target = typeof input?.target === 'string' ? input.target.trim() : '';
  if (!target) throw new EndpointError('target is required');
  const userId = ctx?.user?.id ?? 0;
  const clientId = sanitizeClientId(input?.clientId, `miniapp:${userId}`);
  const res = await runEgressCheck({ rawTarget: target, clientId, userId });
  return {
    id: res.id,
    clientId,
    verdict: res.evaluation.verdict,
    reason: res.evaluation.reason,
    host: res.evaluation.host,
    entropy: res.evaluation.entropy,
    exfilScore: res.evaluation.exfilScore,
    cost: res.evaluation.cost,
    windowCost: res.windowCost,
    quarantined: res.quarantined,
    dnsIps: res.evaluation.dnsIps,
  };
}

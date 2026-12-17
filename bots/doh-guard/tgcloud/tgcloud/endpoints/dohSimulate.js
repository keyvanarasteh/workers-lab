import { EndpointError } from 'sdk';
import { rateLimit } from '../lib/engine/ratelimit.js';
import { evaluatePolicy, normalizeDomain } from '../lib/policy.js';
import { hashProfile, loadPolicySnapshot, recordQueryLog } from '../lib/storage.js';

export default async function (input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId) {
    throw new EndpointError('Authentication required', { status: 401 });
  }
  if (!(await rateLimit(`ep:sim:${userId}`, 30, 60))) {
    throw new EndpointError('Rate limit exceeded', { status: 429 });
  }

  const domain = normalizeDomain(input?.domain);
  if (!domain) {
    throw new EndpointError('Invalid domain name', { status: 400 });
  }

  const snapshot = await loadPolicySnapshot();
  const verdict = evaluatePolicy(domain, snapshot);

  await recordQueryLog({
    domain: verdict.domain,
    qtype: 'SIM',
    decision: verdict.decision,
    matchedRule: verdict.matchedRule,
    category: verdict.category,
    profileHash: hashProfile(`tg:${userId}`),
  });

  return {
    domain: verdict.domain,
    decision: verdict.decision,
    matchedRule: verdict.matchedRule,
    category: verdict.category,
    reason: verdict.reason,
    mode: snapshot.mode,
    sinkhole: snapshot.sinkholeMode,
  };
}

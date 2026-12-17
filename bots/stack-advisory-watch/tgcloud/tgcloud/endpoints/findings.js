import { EndpointError } from 'sdk';
import { isAdmin } from '../lib/engine/admin.js';
import { rateLimit } from '../lib/engine/ratelimit.js';
import { parseSlug } from '../lib/advisory.js';
import { requireEngagement, topFindings } from '../lib/store.js';

// The platform verifies the Mini App's init data first. Findings are evidence: admins only.
export default async function (input, ctx) {
  const uid = ctx.initData?.user?.id;
  if (!uid || !(await isAdmin(uid))) throw new EndpointError('Admins only.', { code: 'FORBIDDEN' });
  if (!(await rateLimit(`findings:${uid}`, 20, 60))) throw new EndpointError('Too many requests.', { code: 'RATE_LIMITED' });
  const slug = parseSlug(input?.engagement);
  await requireEngagement(slug);
  return { findings: await topFindings(slug, 25) };
}

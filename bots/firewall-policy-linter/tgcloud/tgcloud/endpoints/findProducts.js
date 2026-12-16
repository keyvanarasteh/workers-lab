import { findFirewallProducts } from '../lib/linter.js';

export default async function (input) {
  const products = findFirewallProducts({
    segment: typeof input?.segment === 'string' ? input.segment : undefined,
    minGbps: input?.minGbps !== undefined ? Number(input.minGbps) : undefined,
    openSourceOnly: Boolean(input?.openSourceOnly),
  });
  return { products };
}

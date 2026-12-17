import { fetchRange, limit } from '../lib/guard.js';
import { isPrefix } from '../lib/phish.js';

// k-anonymity: the Mini App hashed the password on the device and sends only a 5-character prefix.
// This endpoint never sees the password or the full hash; the Mini App does the matching.
export default async function (input, ctx) {
  const userId = ctx.initData?.user?.id;
  if (!userId) return { error: 'unauthorized' };
  const prefix = String(input?.prefix ?? '').toUpperCase();
  if (!isPrefix(prefix)) return { error: 'Send a 5-character SHA-1 prefix' };
  try {
    await limit('breach', userId);
    return { prefix, body: await fetchRange(prefix) };
  } catch (e) {
    return { error: e.message };
  }
}

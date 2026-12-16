import { recordInteraction } from '../lib/config.js';

/**
 * Capability-authenticated OOB callback endpoint (`?oob=<tokenId>`).
 * Does not require admin privileges or disclose any stored findings; returns only `{ ok: true }`.
 */
export default async function recordHit(input) {
  try {
    await recordInteraction({
      tokenId: input?.tokenId,
      method: input?.method || 'GET',
      sourceTag: input?.sourceTag || 'miniapp-callback',
      note: input?.note || '',
      actorId: null,
      enforceOwner: false,
      requestId: input?.requestId || '',
    });
  } catch {
    // Fail-closed without leaking token existence to external callers
  }
  return { ok: true };
}

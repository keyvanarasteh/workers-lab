import { EndpointError } from 'sdk';
import { INGESTS_PER_HOUR, notifyRun, processBatch } from '../lib/config.js';
import { rateLimit } from '../lib/engine/ratelimit.js';
import { adminOf } from '../lib/miniapp.js';

// The only way a batch enters the Telegram Serverless half: there are no secrets here to verify a signed
// route, so the platform-verified init data of an admin is the authentication. Same validation as Workers.
export default async function (input, ctx) {
  const admin = await adminOf(ctx);
  if (!(await rateLimit(`ad-ingest:${admin}`, INGESTS_PER_HOUR, 3600))) throw new EndpointError(`At most ${INGESTS_PER_HOUR} batches per hour`);
  const raw = input?.batch;
  if (raw === undefined || raw === null || raw === '') throw new EndpointError('Paste a batch first');
  const text = typeof raw === 'string' ? raw : JSON.stringify(raw);
  const r = await processBatch(admin, text, 'miniapp');
  if (!r.ok) return { ok: false, code: r.code, message: r.message };
  await notifyRun(admin, r.runId);
  return { ok: true, run: r.runId, counts: r.counts };
}

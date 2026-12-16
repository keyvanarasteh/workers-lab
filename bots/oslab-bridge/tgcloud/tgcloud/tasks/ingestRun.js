import { cache, db, kv, tasks } from 'sdk';
import { runs } from '../schema.js';
import { getAllowedScope, HMAC_SECRET_KEY, LATEST_CACHE_KEY, recordAudit } from '../lib/config.js';
import { isInScope, validatePayload, verifyHmacSignature } from '../lib/security.js';

/**
 * Ingests a passive, HMAC-SHA256 signed os-lab telemetry event (VM job or MobSF summary).
 * Enforces fail-closed scope, HMAC verification, replay protection, and audit logging.
 */
export default async function ingestRun(input) {
  const scope = await getAllowedScope();
  if (scope.length === 0) {
    return { ok: false, status: 403, error: 'ALLOWED_SCOPE is not configured (fail-closed).' };
  }

  const { rawBody, timestamp, nonce, signature } = input ?? {};
  const secret = await kv.get(HMAC_SECRET_KEY);
  const auth = await verifyHmacSignature(secret, timestamp, nonce, String(rawBody ?? ''), signature);
  if (!auth.ok) {
    return { ok: false, status: 401, error: auth.reason };
  }

  let parsed;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return { ok: false, status: 400, error: 'Malformed JSON payload.' };
  }

  let payload;
  try {
    payload = validatePayload(parsed);
  } catch (err) {
    return { ok: false, status: 400, error: err.message };
  }

  if (!isInScope(scope, payload.vmId, payload.target)) {
    await recordAudit(`vm:${payload.vmId}`, 'ingest', payload.target ?? payload.vmId, 'denied_scope');
    return { ok: false, status: 403, error: `VM "${payload.vmId}" is outside ALLOWED_SCOPE.` };
  }

  const fresh = await cache.add(`oslab:nonce:${nonce}`, 1, { ttl: 600 });
  if (!fresh) {
    await recordAudit(`vm:${payload.vmId}`, 'ingest', payload.vmId, 'denied_replay');
    return { ok: false, status: 409, error: 'Replayed nonce rejected.' };
  }

  const now = Math.floor(Date.now() / 1000);
  await db
    .insert(runs)
    .values({
      runId: payload.runId,
      vmId: payload.vmId,
      platform: payload.platform,
      eventType: payload.eventType,
      status: payload.status,
      appName: payload.appName,
      artifactSha256: payload.artifactSha256,
      securityScore: payload.securityScore,
      highCount: payload.highCount,
      mediumCount: payload.mediumCount,
      lowCount: payload.lowCount,
      summary: payload.summary,
      triageStatus: 'new',
      triagedBy: null,
      createdAt: now,
    })
    .onConflictDoUpdate({
      target: runs.runId,
      set: {
        status: payload.status,
        securityScore: payload.securityScore,
        highCount: payload.highCount,
        mediumCount: payload.mediumCount,
        lowCount: payload.lowCount,
        summary: payload.summary,
      },
    })
    .run();

  await cache.delete(LATEST_CACHE_KEY);
  await recordAudit(`vm:${payload.vmId}`, 'ingest', payload.target ?? payload.vmId, 'accepted');
  await tasks.enqueue('notifyRun', { runId: payload.runId });

  return { ok: true, status: 202, runId: payload.runId };
}

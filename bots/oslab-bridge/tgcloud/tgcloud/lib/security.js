const VALID_PLATFORMS = new Set(['linux', 'windows', 'android']);
const VALID_EVENTS = new Set(['vm_job', 'mobsf_static']);
const VALID_STATUSES = new Set(['started', 'finished', 'failed']);
const SAFE_ID_RE = /^[a-zA-Z0-9._:-]{2,64}$/;
const SHA256_RE = /^[a-fA-F0-9]{64}$/;
const MAX_CLOCK_SKEW_SEC = 300;
const enc = new TextEncoder();

export function normalizeScope(raw) {
  if (!raw) return [];
  const list = Array.isArray(raw) ? raw : String(raw).split(',');
  return [...new Set(list.map((s) => String(s).trim().toLowerCase()).filter(Boolean))];
}

/** Fail-closed scope check: empty scope always returns false. */
export function isInScope(scope, vmId, target) {
  const allowed = normalizeScope(scope);
  if (allowed.length === 0) return false;
  const normalizedVm = String(vmId ?? '').trim().toLowerCase();
  if (!normalizedVm || !allowed.includes(normalizedVm)) return false;
  if (target !== undefined && target !== null && String(target).trim() !== '') {
    const normalizedTarget = String(target).trim().toLowerCase();
    if (!allowed.includes(normalizedTarget)) return false;
  }
  return true;
}

function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function safeEqual(a, b) {
  const x = enc.encode(a);
  const y = enc.encode(b);
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

export async function signHmac(secret, timestamp, nonce, rawBody) {
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(`${timestamp}.${nonce}.${rawBody}`));
  return toHex(sig);
}

export async function verifyHmacSignature(
  secret,
  timestamp,
  nonce,
  rawBody,
  signature,
  nowEpochSec = Math.floor(Date.now() / 1000),
) {
  if (!secret || !String(secret).trim()) return { ok: false, reason: 'Telemetry HMAC secret is not configured.' };
  if (!timestamp || !nonce || !signature) return { ok: false, reason: 'Missing HMAC headers.' };
  const ts = Number(timestamp);
  if (!Number.isInteger(ts) || Math.abs(nowEpochSec - ts) > MAX_CLOCK_SKEW_SEC) {
    return { ok: false, reason: 'Timestamp invalid or expired.' };
  }
  if (String(nonce).length < 8 || String(nonce).length > 128 || !/^[a-zA-Z0-9._-]+$/.test(String(nonce))) {
    return { ok: false, reason: 'Invalid nonce.' };
  }
  const cleanSig = String(signature).trim().toLowerCase().replace(/^sha256=/, '');
  if (!SHA256_RE.test(cleanSig)) return { ok: false, reason: 'Invalid signature format.' };
  const expected = await signHmac(secret, String(timestamp), String(nonce), rawBody);
  if (!safeEqual(expected, cleanSig)) return { ok: false, reason: 'HMAC signature mismatch.' };
  return { ok: true };
}

export function validatePayload(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('Payload must be a JSON object.');
  if ('binary' in raw || 'apk_base64' in raw || 'raw_file' in raw) {
    throw new Error('Raw binary uploads are forbidden; send passive metadata only.');
  }
  const runId = typeof raw.run_id === 'string' ? raw.run_id.trim() : '';
  const vmId = typeof raw.vm_id === 'string' ? raw.vm_id.trim() : '';
  if (!SAFE_ID_RE.test(runId)) throw new Error('Invalid run_id.');
  if (!SAFE_ID_RE.test(vmId)) throw new Error('Invalid vm_id.');
  if (!VALID_PLATFORMS.has(raw.platform)) throw new Error('Invalid platform.');
  if (!VALID_EVENTS.has(raw.event_type)) throw new Error('Invalid event_type.');
  if (!VALID_STATUSES.has(raw.status)) throw new Error('Invalid status.');

  const highCount = raw.high_count ?? 0;
  const mediumCount = raw.medium_count ?? 0;
  const lowCount = raw.low_count ?? 0;
  for (const [k, v] of [['high_count', highCount], ['medium_count', mediumCount], ['low_count', lowCount]]) {
    if (typeof v !== 'number' || !Number.isInteger(v) || v < 0) throw new Error(`Invalid ${k}.`);
  }

  let securityScore = null;
  if (raw.security_score !== undefined && raw.security_score !== null) {
    if (typeof raw.security_score !== 'number' || !Number.isInteger(raw.security_score) || raw.security_score < 0 || raw.security_score > 100) {
      throw new Error('Invalid security_score.');
    }
    securityScore = raw.security_score;
  }

  return {
    runId,
    vmId,
    target: typeof raw.target === 'string' && raw.target.trim() ? raw.target.trim() : null,
    platform: raw.platform,
    eventType: raw.event_type,
    status: raw.status,
    appName: typeof raw.app_name === 'string' ? raw.app_name.trim().slice(0, 120) : null,
    artifactSha256: typeof raw.artifact_sha256 === 'string' && SHA256_RE.test(raw.artifact_sha256.trim())
      ? raw.artifact_sha256.trim().toLowerCase()
      : null,
    securityScore,
    highCount,
    mediumCount,
    lowCount,
    summary: typeof raw.summary === 'string' ? raw.summary.trim().slice(0, 500) : null,
  };
}

export function isHighRisk(run) {
  return (run.highCount ?? 0) > 0 ||
    (run.securityScore !== null && run.securityScore !== undefined && run.securityScore < 50) ||
    run.triageStatus === 'critical';
}

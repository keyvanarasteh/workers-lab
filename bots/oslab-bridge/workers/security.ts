import { hex, hmacSha256, safeEqual } from '@workers-lab/engine';

export type Platform = 'linux' | 'windows' | 'android';
export type EventType = 'vm_job' | 'mobsf_static';
export type JobStatus = 'started' | 'finished' | 'failed';
export type TriageStatus = 'new' | 'reviewed' | 'critical';

export interface TelemetryPayload {
  run_id: string;
  vm_id: string;
  target?: string;
  platform: Platform;
  event_type: EventType;
  status: JobStatus;
  app_name?: string;
  artifact_sha256?: string;
  security_score?: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  summary?: string;
}

const VALID_PLATFORMS = new Set<Platform>(['linux', 'windows', 'android']);
const VALID_EVENTS = new Set<EventType>(['vm_job', 'mobsf_static']);
const VALID_STATUSES = new Set<JobStatus>(['started', 'finished', 'failed']);
const SAFE_ID_RE = /^[a-zA-Z0-9._:-]{2,64}$/;
const SHA256_RE = /^[a-fA-F0-9]{64}$/;
const MAX_CLOCK_SKEW_SEC = 300;

/** Parses comma-separated ALLOWED_SCOPE entries into normalized lowercase identifiers. */
export function parseAllowedScope(raw?: string): string[] {
  if (!raw || !raw.trim()) return [];
  return [...new Set(
    raw
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  )];
}

/** Fail-closed scope verification: empty scope always returns false. */
export function isInScope(scope: readonly string[], vmId: string, target?: string): boolean {
  if (scope.length === 0) return false;
  const normalizedVm = vmId.trim().toLowerCase();
  if (!normalizedVm || !scope.includes(normalizedVm)) return false;
  if (target !== undefined && target.trim() !== '') {
    const normalizedTarget = target.trim().toLowerCase();
    if (!scope.includes(normalizedTarget)) return false;
  }
  return true;
}

/**
 * Verifies HMAC-SHA256 signature over `${timestamp}.${nonce}.${rawBody}` with constant-time compare
 * and ±300s timestamp skew protection.
 */
export async function verifyTelemetryHmac(
  secret: string | undefined,
  timestamp: string | null,
  nonce: string | null,
  rawBody: string,
  signature: string | null,
  nowEpochSec = Math.floor(Date.now() / 1000),
): Promise<{ ok: true } | { ok: false; reason: string }> {
  if (!secret || !secret.trim()) {
    return { ok: false, reason: 'Telemetry HMAC secret is not configured.' };
  }
  if (!timestamp || !nonce || !signature) {
    return { ok: false, reason: 'Missing required HMAC authentication headers.' };
  }
  const ts = Number(timestamp);
  if (!Number.isInteger(ts) || Math.abs(nowEpochSec - ts) > MAX_CLOCK_SKEW_SEC) {
    return { ok: false, reason: 'Timestamp is invalid or outside the allowed replay window.' };
  }
  if (nonce.length < 8 || nonce.length > 128 || !/^[a-zA-Z0-9._-]+$/.test(nonce)) {
    return { ok: false, reason: 'Invalid nonce format.' };
  }
  const normalizedSig = signature.trim().toLowerCase().replace(/^sha256=/, '');
  if (!SHA256_RE.test(normalizedSig)) {
    return { ok: false, reason: 'Invalid signature format.' };
  }
  const expected = hex(await hmacSha256(secret, `${timestamp}.${nonce}.${rawBody}`));
  if (!safeEqual(expected, normalizedSig)) {
    return { ok: false, reason: 'HMAC signature mismatch.' };
  }
  return { ok: true };
}

function asNonNegInt(v: unknown, field: string): number {
  if (v === undefined || v === null) return 0;
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > 100_000) {
    throw new Error(`${field} must be a non-negative integer.`);
  }
  return v;
}

/** Validates and sanitizes incoming passive telemetry JSON (no raw binaries/PII allowed). */
export function validateTelemetryPayload(raw: unknown): TelemetryPayload {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Payload must be a JSON object.');
  }
  const obj = raw as Record<string, unknown>;

  if ('binary' in obj || 'apk_base64' in obj || 'raw_file' in obj) {
    throw new Error('Raw binary uploads are forbidden; send passive metadata and SHA-256 hashes only.');
  }

  const run_id = typeof obj.run_id === 'string' ? obj.run_id.trim() : '';
  const vm_id = typeof obj.vm_id === 'string' ? obj.vm_id.trim() : '';
  if (!SAFE_ID_RE.test(run_id)) throw new Error('Invalid run_id.');
  if (!SAFE_ID_RE.test(vm_id)) throw new Error('Invalid vm_id.');

  const platform = obj.platform as Platform;
  if (!VALID_PLATFORMS.has(platform)) throw new Error('platform must be linux, windows, or android.');

  const event_type = obj.event_type as EventType;
  if (!VALID_EVENTS.has(event_type)) throw new Error('event_type must be vm_job or mobsf_static.');

  const status = obj.status as JobStatus;
  if (!VALID_STATUSES.has(status)) throw new Error('status must be started, finished, or failed.');

  let target: string | undefined;
  if (obj.target !== undefined && obj.target !== null && obj.target !== '') {
    if (typeof obj.target !== 'string' || !SAFE_ID_RE.test(obj.target.trim())) {
      throw new Error('Invalid target identifier.');
    }
    target = obj.target.trim();
  }

  let app_name: string | undefined;
  if (obj.app_name !== undefined && obj.app_name !== null && obj.app_name !== '') {
    if (typeof obj.app_name !== 'string' || obj.app_name.trim().length > 120) {
      throw new Error('app_name must be a string up to 120 chars.');
    }
    app_name = obj.app_name.trim();
  }

  let artifact_sha256: string | undefined;
  if (obj.artifact_sha256 !== undefined && obj.artifact_sha256 !== null && obj.artifact_sha256 !== '') {
    if (typeof obj.artifact_sha256 !== 'string' || !SHA256_RE.test(obj.artifact_sha256.trim())) {
      throw new Error('artifact_sha256 must be a 64-char hex SHA-256 hash.');
    }
    artifact_sha256 = obj.artifact_sha256.trim().toLowerCase();
  }

  let security_score: number | undefined;
  if (obj.security_score !== undefined && obj.security_score !== null) {
    if (typeof obj.security_score !== 'number' || !Number.isInteger(obj.security_score) || obj.security_score < 0 || obj.security_score > 100) {
      throw new Error('security_score must be an integer between 0 and 100.');
    }
    security_score = obj.security_score;
  }

  let summary: string | undefined;
  if (obj.summary !== undefined && obj.summary !== null && obj.summary !== '') {
    if (typeof obj.summary !== 'string' || obj.summary.trim().length > 500) {
      throw new Error('summary must be a string up to 500 chars.');
    }
    summary = obj.summary.trim();
  }

  return {
    run_id,
    vm_id,
    target,
    platform,
    event_type,
    status,
    app_name,
    artifact_sha256,
    security_score,
    high_count: asNonNegInt(obj.high_count, 'high_count'),
    medium_count: asNonNegInt(obj.medium_count, 'medium_count'),
    low_count: asNonNegInt(obj.low_count, 'low_count'),
    summary,
  };
}

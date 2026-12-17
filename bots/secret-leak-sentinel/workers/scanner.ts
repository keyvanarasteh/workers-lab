export interface SecretRule {
  id: string;
  label: string;
  severity: 'critical' | 'high' | 'medium';
  pattern: RegExp;
}

export interface SecretFinding {
  ruleId: string;
  label: string;
  severity: 'critical' | 'high' | 'medium';
  filePath: string;
  maskedMatch: string;
}

export const SECRET_RULES: SecretRule[] = [
  {
    id: 'aws-access-key',
    label: 'AWS Access Key ID',
    severity: 'critical',
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    id: 'github-pat',
    label: 'GitHub Personal Access Token',
    severity: 'critical',
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
  },
  {
    id: 'private-key',
    label: 'PEM Private Key Header',
    severity: 'critical',
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g,
  },
  {
    id: 'telegram-bot-token',
    label: 'Telegram Bot Token',
    severity: 'high',
    pattern: /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g,
  },
  {
    id: 'generic-secret',
    label: 'Hardcoded Secret Assignment',
    severity: 'medium',
    pattern: /\b(?:API_KEY|SECRET_KEY|WEBHOOK_SECRET|ACCESS_TOKEN|AUTH_TOKEN)\s*[:=]\s*["']?([A-Za-z0-9_\-./+]{16,})["']?/gi,
  },
];

/**
 * Splits a raw `git format-patch` / GitHub `.patch` response into per-file `{ filename, patch }` entries.
 */
export function parseUnifiedDiff(rawDiff: string): Array<{ filename: string; patch: string }> {
  const files: Array<{ filename: string; patch: string }> = [];
  const chunks = rawDiff.split(/^diff --git /m).slice(1);
  for (const chunk of chunks) {
    const firstLineEnd = chunk.indexOf('\n');
    const header = firstLineEnd === -1 ? chunk : chunk.slice(0, firstLineEnd);
    const match = /\bb\/(.+)$/.exec(header.trim());
    const filename = match?.[1] ?? 'unknown';
    files.push({ filename, patch: chunk });
  }
  return files;
}

export function maskSecret(raw: string): string {
  const clean = raw.trim();
  if (clean.length <= 8) return '****';
  return `${clean.slice(0, 4)}...${clean.slice(-4)}`;
}

/**
 * Unified diff (patch) içindeki yalnızca eklenen (+) satırları tarar.
 */
export function scanPatchText(filePath: string, patch: string): SecretFinding[] {
  const findings: SecretFinding[] = [];
  const seen = new Set<string>();
  const addedLines = patch
    .split('\n')
    .filter((line) => line.startsWith('+') && !line.startsWith('+++'))
    .map((line) => line.slice(1));

  for (const line of addedLines) {
    for (const rule of SECRET_RULES) {
      rule.pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = rule.pattern.exec(line)) !== null) {
        const value = match[1] ?? match[0];
        const masked = maskSecret(value);
        const dedupKey = `${rule.id}:${filePath}:${masked}`;
        if (seen.has(dedupKey)) continue;
        seen.add(dedupKey);
        findings.push({
          ruleId: rule.id,
          label: rule.label,
          severity: rule.severity,
          filePath,
          maskedMatch: masked,
        });
      }
    }
  }
  return findings;
}

const enc = new TextEncoder();

export async function computeHmacHex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(payload));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function verifyGithubSignature(
  secret: string,
  rawBody: string,
  signatureHeader: string | null,
): Promise<boolean> {
  if (!secret || !signatureHeader || !signatureHeader.startsWith('sha256=')) return false;
  const expected = `sha256=${await computeHmacHex(secret, rawBody)}`;
  return timingSafeEqual(expected, signatureHeader);
}

export async function signRelayEnvelope(
  secret: string,
  timestamp: string,
  nonce: string,
  rawBody: string,
): Promise<string> {
  return computeHmacHex(secret, `${timestamp}.${nonce}.${rawBody}`);
}

export async function verifyRelayEnvelope(
  secret: string,
  timestamp: string | null,
  nonce: string | null,
  signature: string | null,
  rawBody: string,
  nowMs = Date.now(),
  maxSkewSec = 300,
): Promise<{ ok: boolean; reason?: string }> {
  if (!secret || !timestamp || !nonce || !signature) {
    return { ok: false, reason: 'missing_headers' };
  }
  const tsNum = Number(timestamp);
  if (!Number.isFinite(tsNum)) return { ok: false, reason: 'invalid_timestamp' };
  const skewSec = Math.abs(Math.floor(nowMs / 1000) - tsNum);
  if (skewSec > maxSkewSec) return { ok: false, reason: 'timestamp_expired' };

  const expected = await signRelayEnvelope(secret, timestamp, nonce, rawBody);
  if (!timingSafeEqual(expected, signature)) {
    return { ok: false, reason: 'invalid_signature' };
  }
  return { ok: true };
}

import { inCidr, parseIp, UserError } from '@workers-lab/engine';

export type ScopeKind = 'domain' | 'cidr' | 'ip';
export type CanaryKind = 'oob_url' | 'api_key' | 'aws_canary' | 'webhook_token';

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const CIDR_RE = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/;
const TOKEN_ID_RE = /^[a-z0-9]{10,32}$/;

export const CANARY_KINDS: readonly CanaryKind[] = ['oob_url', 'api_key', 'aws_canary', 'webhook_token'];

export function normalizeScopeEntry(raw: string): { target: string; kind: ScopeKind } {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) throw new UserError('Target cannot be empty.');

  const cidrMatch = CIDR_RE.exec(trimmed);
  if (cidrMatch) {
    const ip = parseIp(cidrMatch[1]!);
    const bits = Number(cidrMatch[2]);
    if (!ip || ip.v !== 4 || !Number.isInteger(bits) || bits < 8 || bits > 32) {
      throw new UserError('Invalid IPv4 CIDR (use /8 to /32, e.g. 10.10.0.0/16).');
    }
    return { target: `${cidrMatch[1]}/${bits}`, kind: 'cidr' };
  }

  const cleaned = trimmed.replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '');
  if (!cleaned) throw new UserError('Target cannot be empty.');

  const ip = parseIp(cleaned);
  if (ip && ip.v === 4) {
    return { target: cleaned, kind: 'ip' };
  }

  if (DOMAIN_RE.test(cleaned)) {
    return { target: cleaned, kind: 'domain' };
  }

  throw new UserError('Scope entry must be a valid domain (e.g. lab.example), IPv4, or IPv4 CIDR.');
}

/**
 * Returns the exact authorized scope entry that covers `rawTarget`, or `null` (fail-closed).
 */
export function findMatchingScope(rawTarget: string, scopes: readonly string[]): string | null {
  if (!scopes.length) return null;
  let normalized: { target: string; kind: ScopeKind };
  try {
    normalized = normalizeScopeEntry(rawTarget);
  } catch {
    return null;
  }

  for (const entry of scopes) {
    let scope: { target: string; kind: ScopeKind };
    try {
      scope = normalizeScopeEntry(entry);
    } catch {
      continue;
    }

    if (scope.kind === 'domain' && normalized.kind === 'domain') {
      if (normalized.target === scope.target || normalized.target.endsWith(`.${scope.target}`)) {
        return scope.target;
      }
    } else if (scope.kind === 'ip' && normalized.kind === 'ip') {
      if (normalized.target === scope.target) return scope.target;
    } else if (scope.kind === 'cidr' && normalized.kind === 'ip') {
      if (inCidr(normalized.target, scope.target)) return scope.target;
    } else if (scope.kind === 'cidr' && normalized.kind === 'cidr') {
      const [reqNet, reqBits] = normalized.target.split('/');
      const [, scopeBits] = scope.target.split('/');
      if (Number(reqBits) >= Number(scopeBits) && inCidr(reqNet!, scope.target)) return scope.target;
    }
  }
  return null;
}

export function isTargetInScope(rawTarget: string, scopes: readonly string[]): boolean {
  return findMatchingScope(rawTarget, scopes) !== null;
}

export function isValidTokenId(id: string): boolean {
  return TOKEN_ID_RE.test(id);
}

export function randomTokenId(len = 16): string {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  let out = '';
  for (let i = 0; i < len; i++) out += alphabet[bytes[i]! % alphabet.length];
  return out;
}

export function buildDecoyPayload(kind: CanaryKind, tokenId: string, callbackUrl: string): string {
  switch (kind) {
    case 'api_key':
      return `wpt_canary_${tokenId} (verify via ${callbackUrl})`;
    case 'aws_canary':
      return `CANARY_AWS_${tokenId.slice(0, 12).toUpperCase()} (alert endpoint: ${callbackUrl})`;
    case 'webhook_token':
      return `${callbackUrl}?canary=wh_${tokenId.slice(0, 8)}`;
    case 'oob_url':
    default:
      return callbackUrl;
  }
}

const ALLOWED_FORENSIC_HEADERS = [
  'user-agent',
  'host',
  'cf-ipcountry',
  'referer',
  'origin',
  'content-type',
  'accept',
];

/** Extracts only safe, bounded forensic headers — never stores raw client IPs, Authorization, or Cookie values. */
export function sanitizeForensicHeaders(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  for (const name of ALLOWED_FORENSIC_HEADERS) {
    const val = headers.get(name);
    if (val) out[name] = val.slice(0, 180);
  }
  return out;
}

export function sanitizeBodyPreview(raw: string, maxLen = 400): string {
  return raw.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, ' ').trim().slice(0, maxLen);
}

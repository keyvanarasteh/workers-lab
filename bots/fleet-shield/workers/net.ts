import {
  HttpError,
  PRIVATE_CIDRS,
  UserError,
  hex,
  hmacSha256,
  inCidr,
  nowSec,
  parseIp,
  rateLimit,
  safeEqual,
  sha256Hex,
  type Env,
} from '@workers-lab/engine';

export interface FleetEnv extends Env {
  FLEET_SIGNING_KEY?: string;
}

export interface NormalizedTarget {
  target: string;
  baseIp: string;
  cidr: string;
  isCidr: boolean;
  version: 4 | 6;
  prefix: number;
}

const RESERVED_CIDRS: readonly string[] = [
  ...PRIVATE_CIDRS,
  '224.0.0.0/4',
  '240.0.0.0/4',
  '255.255.255.255/32',
  'ff00::/8',
];

export const MAX_TTL_SEC = 30 * 86_400;
export const MIN_TTL_SEC = 300;
export const DEFAULT_TTL_SEC = 86_400;

function formatIpv4(n: bigint): string {
  return [24n, 16n, 8n, 0n].map((s) => Number((n >> s) & 0xffn)).join('.');
}

function formatIpv6(n: bigint): string {
  const groups: string[] = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(((n >> BigInt(i * 16)) & 0xffffn).toString(16));
  }
  return groups.join(':');
}

function maskIp(n: bigint, bits: number, prefix: number): bigint {
  if (prefix === 0) return 0n;
  const hostBits = BigInt(bits - prefix);
  return (n >> hostBits) << hostBits;
}

/**
 * Validates and canonicalizes an IPv4/IPv6 address or CIDR block.
 * Rejects loopback, private, link-local, CGNAT, multicast, and overly broad ranges.
 */
export function normalizeTarget(
  raw: string,
  opts: { allowCidr?: boolean; forBan?: boolean } = {},
): NormalizedTarget {
  const allowCidr = opts.allowCidr ?? true;
  const forBan = opts.forBan ?? true;
  const trimmed = raw.trim();
  if (!trimmed) throw new UserError('IP or CIDR is required.');

  const parts = trimmed.split('/');
  if (parts.length > 2) throw new UserError('Invalid IP or CIDR format.');
  const [rawBase = '', lenText] = parts;
  if (lenText !== undefined && !allowCidr) {
    throw new UserError('Provide a single IP address without a CIDR prefix.');
  }

  const parsed = parseIp(rawBase);
  if (!parsed) throw new UserError('Invalid IPv4 or IPv6 address.');

  const bits = parsed.v === 4 ? 32 : 128;
  let prefix = bits;
  if (lenText !== undefined) {
    if (!/^\d{1,3}$/.test(lenText)) throw new UserError('Invalid CIDR prefix length.');
    prefix = Number(lenText);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > bits) {
      throw new UserError('CIDR prefix length is out of range.');
    }
  }

  if (forBan) {
    const minPrefix = parsed.v === 4 ? 24 : 48;
    if (prefix < minPrefix) {
      throw new UserError(`Ban CIDR cannot be wider than /${minPrefix} for IPv${parsed.v}.`);
    }
  } else {
    const minPrefix = parsed.v === 4 ? 8 : 32;
    if (prefix < minPrefix) {
      throw new UserError(`Allowlist CIDR cannot be wider than /${minPrefix} for IPv${parsed.v}.`);
    }
  }

  const masked = maskIp(parsed.n, bits, prefix);
  const baseIp = parsed.v === 4 ? formatIpv4(masked) : formatIpv6(masked);
  const cidr = `${baseIp}/${prefix}`;
  const isCidr = lenText !== undefined && prefix < bits;
  const target = isCidr ? cidr : baseIp;

  for (const reserved of RESERVED_CIDRS) {
    if (targetsOverlap(cidr, reserved)) {
      throw new UserError('Private, loopback, link-local, and multicast ranges are protected.');
    }
  }

  return { target, baseIp, cidr, isCidr, version: parsed.v, prefix };
}

function asCidr(raw: string): { base: string; cidr: string } | null {
  const [base = '', lenText] = raw.trim().split('/');
  const parsed = parseIp(base);
  if (!parsed) return null;
  const bits = parsed.v === 4 ? 32 : 128;
  const len = lenText === undefined ? bits : Number(lenText);
  if (!Number.isInteger(len) || len < 0 || len > bits) return null;
  return { base, cidr: `${base}/${len}` };
}

/** True when two IP addresses or CIDR ranges intersect. */
export function targetsOverlap(a: string, b: string): boolean {
  const ca = asCidr(a);
  const cb = asCidr(b);
  if (!ca || !cb) return false;
  return inCidr(ca.base, cb.cidr) || inCidr(cb.base, ca.cidr);
}

/** Parses TTL like "30m", "24h", "7d", or seconds; enforces 5m..30d. */
export function parseTtlSec(raw: string, defaultSec = DEFAULT_TTL_SEC): number {
  const s = raw.trim().toLowerCase();
  if (!s) return defaultSec;
  const m = /^(\d{1,7})(s|m|h|d)?$/.exec(s);
  if (!m) throw new UserError('Invalid TTL. Examples: 30m, 24h, 7d.');
  const num = Number(m[1]);
  const unit = m[2] ?? 's';
  const mult = unit === 'd' ? 86_400 : unit === 'h' ? 3_600 : unit === 'm' ? 60 : 1;
  const sec = num * mult;
  if (!Number.isFinite(sec) || sec < MIN_TTL_SEC || sec > MAX_TTL_SEC) {
    throw new UserError('TTL must be between 5m and 30d.');
  }
  return sec;
}

export function formatDuration(sec: number): string {
  const s = Math.max(0, Math.floor(sec));
  if (s < 60) return `${s}s`;
  const days = Math.floor(s / 86_400);
  const hours = Math.floor((s % 86_400) / 3_600);
  const mins = Math.floor((s % 3_600) / 60);
  if (days > 0) return hours > 0 ? `${days}d ${hours}h` : `${days}d`;
  if (hours > 0) return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
  return `${mins}m`;
}

export function validateAgentName(raw: string): string {
  const name = raw.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{1,30}$/.test(name)) {
    throw new UserError('Server name must be 2–31 lowercase letters, digits, or hyphens.');
  }
  return name;
}

export function validateJail(raw: string): string {
  const jail = raw.trim() || 'sshd';
  if (!/^[a-zA-Z0-9_.:-]{1,32}$/.test(jail)) {
    throw new UserError('Jail name must be 1–32 safe characters.');
  }
  return jail;
}

export function randomHex(bytes = 16): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return hex(buf);
}

export function signingSecret(env: FleetEnv): string {
  return env.FLEET_SIGNING_KEY || env.TELEGRAM_WEBHOOK_SECRET || '';
}

export async function deriveAgentKey(secret: string, agentName: string, keySalt: string): Promise<string> {
  const digest = await hmacSha256(secret, `agent:${agentName}:${keySalt}`);
  return `fsk_${hex(digest).slice(0, 40)}`;
}

export async function signAgentMessage(agentKey: string, message: string): Promise<string> {
  return hex(await hmacSha256(agentKey, message));
}

interface AgentRow {
  name: string;
  key_salt: string;
  key_hash: string;
  enabled: number;
}

/**
 * Verifies HMAC-SHA256 + timestamp freshness (5m) + one-time nonce for agent HTTP routes.
 * Fails closed with 401 on any missing, stale, replayed, or invalid signature.
 */
export async function verifyAgentRequest(
  req: Request,
  signedPayload: string,
  env: FleetEnv,
): Promise<{ agentName: string; agentKey: string }> {
  const secret = signingSecret(env);
  if (!secret) throw new HttpError(401, 'Fleet signing secret is not configured.');

  const rawAgent = req.headers.get('X-Fleet-Agent') ?? '';
  const tsHeader = req.headers.get('X-Fleet-Timestamp') ?? '';
  const nonce = req.headers.get('X-Fleet-Nonce') ?? '';
  const sigHeader = (req.headers.get('X-Fleet-Signature') ?? '').replace(/^sha256=/i, '').toLowerCase();

  if (!rawAgent || !tsHeader || !nonce || !sigHeader) {
    throw new HttpError(401, 'Missing fleet authentication headers.');
  }

  let agentName: string;
  try {
    agentName = validateAgentName(rawAgent);
  } catch {
    throw new HttpError(401, 'Invalid agent identifier.');
  }

  if (!/^\d{9,12}$/.test(tsHeader)) {
    throw new HttpError(401, 'Invalid request timestamp.');
  }
  const ts = Number(tsHeader);
  const now = nowSec();
  if (Math.abs(now - ts) > 300) {
    throw new HttpError(401, 'Stale request timestamp.');
  }

  if (!/^[A-Za-z0-9_-]{8,64}$/.test(nonce)) {
    throw new HttpError(401, 'Invalid request nonce.');
  }

  const allowed = await rateLimit(env.DB, `fs:http:${agentName}`, 60, 60);
  if (!allowed) throw new HttpError(429, 'Agent rate limit exceeded.');

  const row = await env.DB.prepare('SELECT name, key_salt, key_hash, enabled FROM fs_agents WHERE name = ?')
    .bind(agentName)
    .first<AgentRow>();
  if (!row || row.enabled !== 1) {
    throw new HttpError(401, 'Unknown or disabled agent.');
  }

  const agentKey = await deriveAgentKey(secret, agentName, row.key_salt);
  const actualKeyHash = await sha256Hex(agentKey);
  if (!safeEqual(actualKeyHash, row.key_hash)) {
    throw new HttpError(401, 'Agent credential mismatch.');
  }

  const expectedSig = await signAgentMessage(agentKey, `${ts}.${nonce}.${signedPayload}`);
  if (!safeEqual(expectedSig, sigHeader)) {
    throw new HttpError(401, 'Invalid HMAC signature.');
  }

  const nonceRes = await env.DB.prepare(
    'INSERT INTO fs_nonces (agent_name, nonce, expires_at) VALUES (?, ?, ?) ON CONFLICT (agent_name, nonce) DO NOTHING',
  )
    .bind(agentName, nonce, now + 600)
    .run();
  if ((nonceRes.meta.changes ?? 0) !== 1) {
    throw new HttpError(401, 'Replayed request nonce.');
  }

  await env.DB.prepare('UPDATE fs_agents SET last_seen_at = ?, alerted_offline = 0 WHERE name = ?')
    .bind(now, agentName)
    .run();

  return { agentName, agentKey };
}

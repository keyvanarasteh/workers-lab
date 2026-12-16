// Pure JS scope & token helpers for Telegram Serverless (no URL / TextEncoder / Buffer).

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const CIDR_RE = /^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\/(\d{1,2})$/;
const TOKEN_RE = /^[a-z0-9]{10,32}$/;

export const CANARY_KINDS = ['api_key', 'aws_canary', 'webhook_token'];

function parseIpv4Int(s) {
  const m = IPV4_RE.exec(s);
  if (!m) return null;
  let val = 0;
  for (let i = 1; i <= 4; i++) {
    const oct = Number(m[i]);
    if (!Number.isInteger(oct) || oct < 0 || oct > 255) return null;
    val = (val * 256) + oct;
  }
  return val >>> 0;
}

function ipInCidr(ipStr, cidrStr) {
  const m = CIDR_RE.exec(cidrStr);
  if (!m) return false;
  const ip = parseIpv4Int(ipStr);
  const net = parseIpv4Int(m[1]);
  const bits = Number(m[2]);
  if (ip === null || net === null || bits < 8 || bits > 32) return false;
  const mask = bits === 32 ? 0xffffffff : (~((1 << (32 - bits)) - 1)) >>> 0;
  return (ip & mask) === (net & mask);
}

export function normalizeScopeEntry(raw) {
  const trimmed = String(raw || '').trim().toLowerCase();
  if (!trimmed) return null;

  const cidr = CIDR_RE.exec(trimmed);
  if (cidr) {
    const bits = Number(cidr[2]);
    if (parseIpv4Int(cidr[1]) !== null && Number.isInteger(bits) && bits >= 8 && bits <= 32) {
      return { target: `${cidr[1]}/${bits}`, kind: 'cidr' };
    }
    return null;
  }

  const cleaned = trimmed.replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '');
  if (!cleaned) return null;
  if (parseIpv4Int(cleaned) !== null) return { target: cleaned, kind: 'ip' };
  if (DOMAIN_RE.test(cleaned)) return { target: cleaned, kind: 'domain' };
  return null;
}

export function isTargetInScope(rawTarget, scopes) {
  if (!Array.isArray(scopes) || !scopes.length) return false;
  const norm = normalizeScopeEntry(rawTarget);
  if (!norm) return false;

  for (const s of scopes) {
    const scope = normalizeScopeEntry(s);
    if (!scope) continue;
    if (scope.kind === 'domain' && norm.kind === 'domain') {
      if (norm.target === scope.target || norm.target.endsWith(`.${scope.target}`)) return true;
    } else if (scope.kind === 'ip' && norm.kind === 'ip') {
      if (norm.target === scope.target) return true;
    } else if (scope.kind === 'cidr' && norm.kind === 'ip') {
      if (ipInCidr(norm.target, scope.target)) return true;
    } else if (scope.kind === 'cidr' && norm.kind === 'cidr') {
      const [reqNet, reqBits] = norm.target.split('/');
      const [, scopeBits] = scope.target.split('/');
      if (Number(reqBits) >= Number(scopeBits) && ipInCidr(reqNet, scope.target)) return true;
    }
  }
  return false;
}

export function isValidTokenId(id) {
  return TOKEN_RE.test(String(id || ''));
}

export function makeTokenId(len = 16) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let out = '';
  for (let i = 0; i < len; i++) {
    out += alphabet[Math.floor(Math.random() * alphabet.length)];
  }
  return out;
}

export function buildDecoy(kind, tokenId, baseUrl) {
  const callback = `${baseUrl || 'https://oob.lab.invalid'}/c/${tokenId}`;
  if (kind === 'api_key') return `wpt_canary_${tokenId} (${callback})`;
  if (kind === 'aws_canary') return `CANARY_AWS_${tokenId.slice(0, 12).toUpperCase()} (${callback})`;
  if (kind === 'webhook_token') return `${callback}?canary=wh_${tokenId.slice(0, 8)}`;
  return callback;
}

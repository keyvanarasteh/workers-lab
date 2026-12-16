import { UserError } from './engine/validate.js';

export const MIN_TTL_SEC = 300;
export const DEFAULT_TTL_SEC = 86_400;
export const MAX_TTL_SEC = 30 * 86_400;

const RESERVED_CIDRS = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '224.0.0.0/4',
  '240.0.0.0/4',
  '255.255.255.255/32',
  '::/128',
  '::1/128',
  'fc00::/7',
  'fe80::/10',
  'ff00::/8',
];

function parseIpv4(ip) {
  const parts = String(ip).split('.');
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = (n << 8n) | BigInt(v);
  }
  return n;
}

function parseIpv6(ip) {
  let s = String(ip).toLowerCase();
  if (s.includes('.')) {
    const at = s.lastIndexOf(':');
    const tail = parseIpv4(s.slice(at + 1));
    if (tail === null) return null;
    s = `${s.slice(0, at + 1)}${(tail >> 16n).toString(16)}:${(tail & 0xffffn).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const groups = (x) => (x ? x.split(':') : []);
  const head = groups(halves[0]);
  const tail = halves.length === 2 ? groups(halves[1]) : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? head.length !== 8 : missing < 1) return null;
  const all = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  let n = 0n;
  for (const g of all) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    n = (n << 16n) | BigInt(`0x${g}`);
  }
  return n;
}

export function parseIp(ip) {
  const a = parseIpv4(ip);
  if (a !== null) return { v: 4, n: a };
  const b = parseIpv6(String(ip).replace(/^\[|\]$/g, ''));
  return b === null ? null : { v: 6, n: b };
}

function formatIpv4(n) {
  return [24n, 16n, 8n, 0n].map((s) => Number((n >> s) & 0xffn)).join('.');
}

function formatIpv6(n) {
  const out = [];
  for (let i = 7; i >= 0; i--) out.push(((n >> BigInt(i * 16)) & 0xffffn).toString(16));
  return out.join(':');
}

function maskIp(n, bits, prefix) {
  if (prefix === 0) return 0n;
  const shift = BigInt(bits - prefix);
  return (n >> shift) << shift;
}

export function inCidr(ip, cidr) {
  const [base = '', lenText] = String(cidr).trim().split('/');
  const a = parseIp(ip);
  const b = parseIp(base);
  if (!a || !b || a.v !== b.v) return false;
  const bits = a.v === 4 ? 32 : 128;
  const len = lenText === undefined ? bits : Number(lenText);
  if (!Number.isInteger(len) || len < 0 || len > bits) return false;
  const shift = BigInt(bits - len);
  return a.n >> shift === b.n >> shift;
}

export function targetsOverlap(a, b) {
  const [ba = '', la] = String(a).trim().split('/');
  const [bb = '', lb] = String(b).trim().split('/');
  const pa = parseIp(ba);
  const pb = parseIp(bb);
  if (!pa || !pb || pa.v !== pb.v) return false;
  const bits = pa.v === 4 ? 32 : 128;
  const ca = `${ba}/${la === undefined ? bits : Number(la)}`;
  const cb = `${bb}/${lb === undefined ? bits : Number(lb)}`;
  return inCidr(ba, cb) || inCidr(bb, ca);
}

export function normalizeTarget(raw, { allowCidr = true, forBan = true } = {}) {
  const trimmed = String(raw ?? '').trim();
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

  const minPrefix = forBan ? (parsed.v === 4 ? 24 : 48) : (parsed.v === 4 ? 8 : 32);
  if (prefix < minPrefix) {
    throw new UserError(`${forBan ? 'Ban' : 'Allowlist'} CIDR cannot be wider than /${minPrefix} for IPv${parsed.v}.`);
  }

  const baseIp = parsed.v === 4 ? formatIpv4(maskIp(parsed.n, bits, prefix)) : formatIpv6(maskIp(parsed.n, bits, prefix));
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

export function parseTtlSec(raw, defaultSec = DEFAULT_TTL_SEC) {
  const s = String(raw ?? '').trim().toLowerCase();
  if (!s) return defaultSec;
  const m = /^(\d{1,7})(s|m|h|d)?$/.exec(s);
  if (!m) throw new UserError('Invalid TTL. Examples: 30m, 24h, 7d.');
  const mult = m[2] === 'd' ? 86_400 : m[2] === 'h' ? 3_600 : m[2] === 'm' ? 60 : 1;
  const sec = Number(m[1]) * mult;
  if (!Number.isFinite(sec) || sec < MIN_TTL_SEC || sec > MAX_TTL_SEC) {
    throw new UserError('TTL must be between 5m and 30d.');
  }
  return sec;
}

export function formatDuration(sec) {
  const s = Math.max(0, Math.floor(sec));
  if (s < 60) return `${s}s`;
  const days = Math.floor(s / 86_400);
  const hours = Math.floor((s % 86_400) / 3_600);
  const mins = Math.floor((s % 3_600) / 60);
  if (days > 0) return hours > 0 ? `${days}d ${hours}h` : `${days}d`;
  if (hours > 0) return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
  return `${mins}m`;
}

export function validateServerName(raw) {
  const name = String(raw ?? '').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{1,30}$/.test(name)) {
    throw new UserError('Server name must be 2–31 lowercase letters, digits, or hyphens.');
  }
  return name;
}

export function validateJail(raw) {
  const jail = String(raw ?? '').trim() || 'sshd';
  if (!/^[a-zA-Z0-9_.:-]{1,32}$/.test(jail)) {
    throw new UserError('Jail name must be 1–32 safe characters.');
  }
  return jail;
}

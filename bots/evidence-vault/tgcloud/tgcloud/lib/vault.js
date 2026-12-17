/** Pure helpers of the vault on Telegram Serverless: parsing, the fail-closed scope check and the custody chain. */
import { UserError } from './engine/validate.js';
import { sha256 } from './sha256.js';

export const now = () => Math.floor(Date.now() / 1000);

export function parseCode(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{1,31}$/.test(s)) throw new UserError('Engagement code: 2–32 characters, a–z, 0–9 and -.');
  return s;
}

export function parseSha256(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(s)) throw new UserError('SHA-256 must be 64 hex characters.');
  return s;
}

export function parseLabel(raw) {
  const s = String(raw ?? '').replace(/\s+/g, ' ').trim();
  if (s.length < 2 || s.length > 120) throw new UserError('Label: 2–120 characters.');
  return s;
}

const HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;

export function ipv4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255)) return null;
  return parts.reduce((n, p) => n * 256 + p, 0);
}

/** An IPv6 address as a BigInt, or null. Accepts `::` compression and an embedded IPv4 tail. */
export function ipv6(s) {
  if (typeof s !== 'string' || !s.includes(':') || !/^[0-9a-f:.]+$/.test(s)) return null;
  let str = s;
  const v4 = /(\d{1,3}(?:\.\d{1,3}){3})$/.exec(str);
  if (v4) {
    const n = ipv4(v4[1]);
    if (n === null) return null;
    str = `${str.slice(0, -v4[1].length)}${Math.floor(n / 65536).toString(16)}:${(n % 65536).toString(16)}`;
  }
  const halves = str.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = 8 - head.length - tail.length;
  if (halves.length === 1 ? head.length !== 8 : fill < 1) return null;
  const groups = [...head, ...Array(halves.length === 2 ? fill : 0).fill('0'), ...tail];
  if (groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.reduce((n, g) => (n << 16n) + BigInt(parseInt(g, 16)), 0n);
}

/** RFC 5952 text of an IPv6 BigInt, so the same address always compares equal as a string. */
function formatIpv6(n) {
  const groups = Array.from({ length: 8 }, (_, i) => Number((n >> BigInt(16 * (7 - i))) & 0xffffn));
  let best = [-1, 0];
  for (let i = 0; i < 8;) {
    if (groups[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > best[1] && j - i > 1) best = [i, j - i];
    i = j;
  }
  const hexes = groups.map((g) => g.toString(16));
  if (best[0] < 0) return hexes.join(':');
  return `${hexes.slice(0, best[0]).join(':')}::${hexes.slice(best[0] + best[1]).join(':')}`;
}

/** A host name, `*.domain`, an IPv4 or IPv6 address, or a CIDR no wider than /8. */
export function parseScopeEntry(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  const [base, len] = s.split('/');
  const v6 = ipv6(base);
  if (ipv4(base) !== null || v6 !== null) {
    const ip = v6 !== null ? formatIpv6(v6) : base;
    if (len === undefined) return ip;
    const n = Number(len);
    if (Number.isInteger(n) && n >= 8 && n <= (v6 !== null ? 128 : 32)) return `${ip}/${n}`;
    throw new UserError('CIDR prefix too wide or invalid (at least /8).');
  }
  const host = s.startsWith('*.') ? s.slice(2) : s;
  if (HOST.test(host) && host.includes('.')) return s;
  throw new UserError('Scope entry must be a host name, *.domain, an IP address or a CIDR.');
}

export function parseTarget(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  const v6 = ipv6(s);
  if (v6 !== null) return formatIpv6(v6);
  if (ipv4(s) !== null || (HOST.test(s) && s.includes('.'))) return s;
  throw new UserError('Target must be a host name or an IP address.');
}

function inCidr(ip, cidr) {
  const [base, len] = cidr.split('/');
  const n = Number(len);
  const a4 = ipv4(ip);
  const b4 = ipv4(base);
  if (a4 !== null && b4 !== null) {
    const size = 2 ** (32 - n);
    return Math.floor(a4 / size) === Math.floor(b4 / size);
  }
  const a6 = ipv6(ip);
  const b6 = ipv6(base);
  if (a6 === null || b6 === null) return false;
  const shift = BigInt(128 - n);
  return a6 >> shift === b6 >> shift;
}

/**
 * Fail closed: an empty scope matches nothing; `*.domain` matches sub-domains only, not the apex.
 * Returns the entry that allowed the target, or null.
 */
export function matchScope(target, entries) {
  const isIp = ipv4(target) !== null || ipv6(target) !== null;
  return entries.find((e) => {
    if (e === target) return true;
    if (isIp) return e.includes('/') && inCidr(target, e);
    return e.startsWith('*.') && target.endsWith(e.slice(1));
  }) ?? null;
}

export const inScope = (target, entries) => matchScope(target, entries) !== null;

export const GENESIS = '0'.repeat(64);

/**
 * What every link of an item's chain is bound to. v1 (legacy): the sealed digest only. v2: the digest and the
 * item's engagement, target and label, so editing them breaks the chain. This platform has no secrets, so the
 * chain cannot be keyed here; the chain head the bot sends to the admin is the outside anchor instead.
 */
export const CHAIN_META = 2;
export const chainSeal = (item) => ({ v: item.chainV ?? 1, sha256: item.sha256, code: item.code, target: item.target, label: item.label });
const sealOf = (seal) => (typeof seal === 'string' ? { v: 1, sha256: seal } : seal);

export const linkHash = (l, seal) => {
  const s = sealOf(seal);
  const base = [l.prevHash, l.evidenceId, l.seq, l.action, l.actor, l.holder, l.at, s.sha256];
  return sha256((s.v === CHAIN_META ? [...base, s.code, s.target, s.label] : base).join('|'));
};

export function nextLink(prev, evidenceId, action, actor, holder, at, seal) {
  const seq = (prev?.seq ?? 0) + 1;
  const base = { key: `${evidenceId}|${seq}`, evidenceId, seq, action, actor, holder, at, prevHash: prev?.hash ?? GENESIS };
  return { ...base, hash: linkHash(base, seal) };
}

/** Index of the first broken link, or -1 when the whole chain from the genesis is intact. */
export function verifyChain(links, seal) {
  let prev = GENESIS;
  for (let i = 0; i < links.length; i++) {
    const l = links[i];
    if (l.seq !== i + 1 || l.prevHash !== prev || l.hash !== linkHash(l, seal)) return i;
    prev = l.hash;
  }
  return links.length ? -1 : 0;
}

/** Random hex id. The platform documents no WebCrypto; ids are labels, never secrets. */
export function newId(len = 12) {
  const c = globalThis.crypto;
  if (c?.getRandomValues) return [...c.getRandomValues(new Uint8Array(len / 2))].map((b) => b.toString(16).padStart(2, '0')).join('');
  let s = '';
  while (s.length < len) s += Math.floor(Math.random() * 16).toString(16);
  return s;
}

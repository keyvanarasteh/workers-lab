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

/** A host name, `*.domain`, an IPv4 address or an IPv4 CIDR no wider than /8. */
export function parseScopeEntry(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  const [base, len] = s.split('/');
  if (ipv4(base) !== null) {
    if (len === undefined) return base;
    const n = Number(len);
    if (Number.isInteger(n) && n >= 8 && n <= 32) return `${base}/${n}`;
    throw new UserError('CIDR prefix too wide or invalid (at least /8).');
  }
  const host = s.startsWith('*.') ? s.slice(2) : s;
  if (HOST.test(host) && host.includes('.')) return s;
  throw new UserError('Scope entry must be a host name, *.domain, an IPv4 address or a CIDR.');
}

export function parseTarget(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  if (ipv4(s) !== null || (HOST.test(s) && s.includes('.'))) return s;
  throw new UserError('Target must be a host name or an IPv4 address.');
}

function inCidr(ip, cidr) {
  const [base, len] = cidr.split('/');
  const a = ipv4(ip);
  const b = ipv4(base);
  if (a === null || b === null) return false;
  const size = 2 ** (32 - Number(len));
  return Math.floor(a / size) === Math.floor(b / size);
}

/** Fail closed: an empty scope matches nothing; `*.domain` matches sub-domains only, not the apex. */
export function inScope(target, entries) {
  if (!entries.length) return false;
  const isIp = ipv4(target) !== null;
  return entries.some((e) => {
    if (e === target) return true;
    if (isIp) return e.includes('/') && inCidr(target, e);
    return e.startsWith('*.') && target.endsWith(e.slice(1));
  });
}

export const GENESIS = '0'.repeat(64);

export const linkHash = (l, sealed) =>
  sha256([l.prevHash, l.evidenceId, l.seq, l.action, l.actor, l.holder, l.at, sealed].join('|'));

export function nextLink(prev, evidenceId, action, actor, holder, at, sealed) {
  const seq = (prev?.seq ?? 0) + 1;
  const base = { key: `${evidenceId}|${seq}`, evidenceId, seq, action, actor, holder, at, prevHash: prev?.hash ?? GENESIS };
  return { ...base, hash: linkHash(base, sealed) };
}

/** Index of the first broken link, or -1 when the whole chain from the genesis is intact. */
export function verifyChain(links, sealed) {
  let prev = GENESIS;
  for (let i = 0; i < links.length; i++) {
    const l = links[i];
    if (l.seq !== i + 1 || l.prevHash !== prev || l.hash !== linkHash(l, sealed)) return i;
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

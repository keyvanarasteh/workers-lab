/**
 * Pure helpers of the Evidence Vault: input parsing, the scope check, the custody hash chain and the
 * signed reviewer links. No bindings here, so every rule can be unit tested on its own.
 */
import { hex, hmacSha256, inCidr, parseIp, safeEqual, sha256Hex, UserError } from '@workers-lab/engine';

/** Engagement codes: short, lower case, safe inside callback data and URLs. */
export function parseCode(raw: string | undefined): string {
  const s = (raw ?? '').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{1,31}$/.test(s)) throw new UserError('Engagement code: 2–32 characters, a–z, 0–9 and -.');
  return s;
}

/** A lower-case hex SHA-256 digest (64 characters). */
export function parseSha256(raw: string | undefined): string {
  const s = (raw ?? '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(s)) throw new UserError('SHA-256 must be 64 hex characters.');
  return s;
}

export function parseLabel(raw: string | undefined): string {
  const s = (raw ?? '').replace(/\s+/g, ' ').trim();
  if (s.length < 2 || s.length > 120) throw new UserError('Label: 2–120 characters.');
  return s;
}

const HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;

/**
 * A scope entry: a host name (`lab.example.com`, `*.lab.example.com`), an IP or a CIDR.
 * Private lab ranges are allowed here: the vault never connects to a target, it only labels evidence with it.
 */
export function parseScopeEntry(raw: string | undefined): string {
  const s = (raw ?? '').trim().toLowerCase();
  const [base = '', len] = s.split('/');
  if (parseIp(base)) {
    if (len === undefined) return base;
    const bits = parseIp(base)!.v === 4 ? 32 : 128;
    const n = Number(len);
    if (Number.isInteger(n) && n >= 8 && n <= bits) return `${base}/${n}`;
    throw new UserError('CIDR prefix too wide or invalid (at least /8).');
  }
  const host = s.startsWith('*.') ? s.slice(2) : s;
  if (HOST.test(host) && host.includes('.')) return s;
  throw new UserError('Scope entry must be a host name, *.domain, an IP or a CIDR.');
}

/** A target named on a piece of evidence: a host name or an IP (no wildcard, no range). */
export function parseTarget(raw: string | undefined): string {
  const s = (raw ?? '').trim().toLowerCase();
  if (parseIp(s)) return s;
  if (HOST.test(s) && s.includes('.')) return s;
  throw new UserError('Target must be a host name or an IP address.');
}

/**
 * Fail closed: an empty scope matches nothing. A host matches itself, or `*.domain` for any sub-domain
 * (not the apex). An IP matches itself or a CIDR that contains it.
 */
export function inScope(target: string, scope: readonly string[]): boolean {
  if (!scope.length) return false;
  const ip = parseIp(target);
  for (const entry of scope) {
    if (ip) {
      if (entry === target || (entry.includes('/') && inCidr(target, entry))) return true;
      continue;
    }
    if (entry === target) return true;
    if (entry.startsWith('*.') && target.endsWith(entry.slice(1))) return true;
  }
  return false;
}

export async function sha256Bytes(data: ArrayBuffer | Uint8Array): Promise<string> {
  return hex(await crypto.subtle.digest('SHA-256', data));
}

/** One link of the custody chain. Changing any field of any earlier link changes every later hash. */
export interface CustodyLink {
  evidence_id: string;
  seq: number;
  action: string;
  actor: number;
  holder: number;
  at: number;
  prev_hash: string;
  hash: string;
}

export const GENESIS = '0'.repeat(64);

export function linkHash(l: Omit<CustodyLink, 'hash'>, sealedDigest: string): Promise<string> {
  return sha256Hex([l.prev_hash, l.evidence_id, l.seq, l.action, l.actor, l.holder, l.at, sealedDigest].join('|'));
}

export async function nextLink(
  prev: CustodyLink | null, evidenceId: string, action: string, actor: number, holder: number, at: number, sealedDigest: string,
): Promise<CustodyLink> {
  const base = { evidence_id: evidenceId, seq: (prev?.seq ?? 0) + 1, action, actor, holder, at, prev_hash: prev?.hash ?? GENESIS };
  return { ...base, hash: await linkHash(base, sealedDigest) };
}

/** Walks the chain from the genesis: the index of the first broken link, or -1 when the chain is intact. */
export async function verifyChain(links: readonly CustodyLink[], sealedDigest: string): Promise<number> {
  let prev = GENESIS;
  for (const [i, l] of links.entries()) {
    if (l.seq !== i + 1 || l.prev_hash !== prev) return i;
    if (l.hash !== (await linkHash(l, sealedDigest))) return i;
    prev = l.hash;
  }
  return links.length ? -1 : 0;
}

/** Random, URL-safe id: 12 hex characters for evidence, longer for links. */
export function newId(bytes = 6): string {
  return hex(crypto.getRandomValues(new Uint8Array(bytes)));
}

export async function signLink(secret: string, linkId: string, exp: number): Promise<string> {
  return hex(await hmacSha256(secret, `review|${linkId}|${exp}`));
}

/** Constant-time check of a reviewer link signature; an empty secret never verifies (fail closed). */
export async function verifyLinkSig(secret: string | undefined, linkId: string, exp: number, sig: string): Promise<boolean> {
  if (!secret) return false;
  return safeEqual(await signLink(secret, linkId, exp), sig);
}

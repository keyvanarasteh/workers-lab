/**
 * stack-advisory-watch rules for Telegram Serverless: the same scope check, parsing and ranking as the
 * Workers half (`workers/logic.ts`). Passive only: the bot reads OSV.dev and CISA KEV, never an asset.
 */
import { UserError } from './engine/validate.js';

export const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch';
export const OSV_VULN_URL = 'https://api.osv.dev/v1/vulns/';
export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const FEED_PREFIXES = ['https://api.osv.dev/', 'https://www.cisa.gov/'];
export const KEEP_SEC = 90 * 86_400;
export const MAX_STACK = 200;
export const ECOSYSTEMS = ['npm', 'PyPI', 'Go', 'Maven', 'crates.io', 'Packagist', 'RubyGems', 'NuGet', 'Hex', 'Pub'];
export const nowSec = () => Math.floor(Date.now() / 1000);

/** Allow-list before every fetch (security rule 8, MYO062 rule 2). */
export const isFeedUrl = (url) => typeof url === 'string' && FEED_PREFIXES.some((p) => url.startsWith(p)) && !/[@\s]/.test(url);

// ---------------------------------------------------------------- IPs (no URL or net module on Serverless)

function ipv4(s) {
  const p = s.split('.');
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return null;
  return p.reduce((n, x) => (n << 8n) | BigInt(Number(x)), 0n);
}

function ipv6(s) {
  if (!/^[0-9a-f:]+$/.test(s) || (s.match(/::/g) ?? []).length > 1) return null;
  const [head, tail = null] = s.split('::');
  const h = head ? head.split(':') : [];
  const t = tail === null ? [] : tail ? tail.split(':') : [];
  const missing = 8 - h.length - t.length;
  if ((tail === null && missing !== 0) || (tail !== null && missing < 1)) return null;
  const groups = [...h, ...Array(tail === null ? 0 : missing).fill('0'), ...t];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.reduce((n, g) => (n << 16n) | BigInt(parseInt(g, 16)), 0n);
}

export function parseIp(s) {
  const a = ipv4(String(s));
  if (a !== null) return { v: 4, n: a };
  const b = ipv6(String(s).toLowerCase());
  return b === null ? null : { v: 6, n: b };
}

export function inCidr(ip, cidr) {
  const [base, bitsRaw] = String(cidr).split('/');
  const a = parseIp(ip);
  const b = parseIp(base ?? '');
  const bits = Number(bitsRaw);
  if (!a || !b || a.v !== b.v) return false;
  const width = a.v === 4 ? 32 : 128;
  if (!Number.isInteger(bits) || bits < 0 || bits > width) return false;
  const shift = BigInt(width - bits);
  return a.n >> shift === b.n >> shift;
}

// ---------------------------------------------------------------- input

const SLUG_RE = /^[a-z0-9][a-z0-9-]{1,31}$/;
const DOMAIN_RE = /^(?=.{3,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const PKG_RE = /^[A-Za-z0-9@._/:+-]{1,128}$/;
const VER_RE = /^[A-Za-z0-9.+_~:-]{1,64}$/;

export function parseSlug(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  if (!SLUG_RE.test(s)) throw new UserError('Engagement slugs are 2–32 characters: a–z, 0–9 and -.');
  return s;
}

export function parseScopeEntry(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  if (/^[0-9a-f:.]+\/\d{1,3}$/.test(s)) {
    const [ip, bits] = s.split('/');
    const parsed = parseIp(ip);
    const n = Number(bits);
    if (!parsed || !Number.isInteger(n) || n < (parsed.v === 4 ? 16 : 32) || n > (parsed.v === 4 ? 32 : 128)) {
      throw new UserError('CIDR must be a valid IPv4 /16–/32 or IPv6 /32–/128.');
    }
    return { kind: 'cidr', value: `${ip}/${n}` };
  }
  if (!DOMAIN_RE.test(s)) throw new UserError('Scope entries are a domain (example.com) or a CIDR (203.0.113.0/24).');
  return { kind: 'domain', value: s };
}

/** Scope first: a host is in scope only if an entry covers it. Empty scope = nothing is. */
export function inScope(asset, entries) {
  const a = String(asset ?? '').trim().toLowerCase();
  if (!a) return false;
  const ip = parseIp(a);
  return entries.some((s) => (s.kind === 'cidr' ? ip !== null && inCidr(a, s.value) : !ip && (a === s.value || a.endsWith(`.${s.value}`))));
}

export function parseStackArgs([asset, eco, pkg, version, tierRaw]) {
  const host = String(asset ?? '').trim().toLowerCase();
  if (!host || (!DOMAIN_RE.test(host) && !parseIp(host))) throw new UserError('Asset must be a host name or an IP address.');
  const ecosystem = ECOSYSTEMS.find((e) => e.toLowerCase() === String(eco ?? '').toLowerCase());
  if (!ecosystem) throw new UserError(`Ecosystem must be one of: ${ECOSYSTEMS.join(', ')}.`);
  if (!PKG_RE.test(pkg ?? '')) throw new UserError('Package name: 1–128 characters, no spaces.');
  if (!VER_RE.test(version ?? '')) throw new UserError('Version: 1–64 characters, e.g. 4.17.1');
  const tier = tierRaw === undefined ? 2 : Number(tierRaw);
  if (![1, 2, 3].includes(tier)) throw new UserError('Tier is 1 (crown jewel), 2 (default) or 3 (low value).');
  return { asset: host, ecosystem, pkg, version, tier };
}

// ---------------------------------------------------------------- CVSS 3.x and OSV

const W = { AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }, AC: { L: 0.77, H: 0.44 }, UI: { N: 0.85, R: 0.62 }, CIA: { H: 0.56, L: 0.22, N: 0 } };
const roundUp = (x) => {
  const i = Math.round(x * 100_000);
  return i % 10_000 === 0 ? i / 100_000 : (Math.floor(i / 10_000) + 1) / 10;
};

export function cvss3Score(vector) {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const m = Object.fromEntries(vector.split('/').slice(1).map((p) => p.split(':')));
  const changed = m.S === 'C';
  if (m.S !== 'U' && m.S !== 'C') return null;
  const pr = m.PR === 'N' ? 0.85 : m.PR === 'L' ? (changed ? 0.68 : 0.62) : m.PR === 'H' ? (changed ? 0.5 : 0.27) : undefined;
  const v = [W.AV[m.AV], W.AC[m.AC], W.UI[m.UI], W.CIA[m.C], W.CIA[m.I], W.CIA[m.A], pr];
  if (v.some((x) => x === undefined)) return null;
  const [av, ac, ui, c, i, a] = v;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  if (impact <= 0) return 0;
  return roundUp(Math.min((changed ? 1.08 : 1) * (impact + 8.22 * av * ac * pr * ui), 10));
}

export function severityOf(score) {
  if (score === null) return 'UNKNOWN';
  if (score >= 9) return 'CRITICAL';
  if (score >= 7) return 'HIGH';
  if (score >= 4) return 'MODERATE';
  return score > 0 ? 'LOW' : 'UNKNOWN';
}

const POC_RE = /exploit-db\.com|packetstormsecurity|\/poc\b|[-_/]poc[-_/]|proof[-_ ]of[-_ ]concept|\/exploits?\//i;

export function parseOsvVuln(raw) {
  const o = raw ?? {};
  const id = typeof o.id === 'string' && /^[A-Za-z0-9._:-]{3,64}$/.test(o.id) ? o.id : null;
  if (!id) return null;
  const aliases = Array.isArray(o.aliases) ? o.aliases.filter((a) => typeof a === 'string' && a.length < 64).slice(0, 10) : [];
  const text = (typeof o.summary === 'string' && o.summary) || (typeof o.details === 'string' ? o.details : '') || id;
  let dbSev = String(o.database_specific?.severity ?? '').toUpperCase();
  if (dbSev === 'MEDIUM') dbSev = 'MODERATE';
  let severity = ['CRITICAL', 'HIGH', 'MODERATE', 'LOW'].includes(dbSev) ? dbSev : 'UNKNOWN';
  if (severity === 'UNKNOWN' && Array.isArray(o.severity)) {
    for (const s of o.severity) {
      const sc = typeof s?.score === 'string' ? cvss3Score(s.score) : null;
      if (sc !== null) {
        severity = severityOf(sc);
        break;
      }
    }
  }
  const refs = Array.isArray(o.references) ? o.references : [];
  const poc = refs.some((r) => r?.type === 'EVIDENCE' || (typeof r?.url === 'string' && POC_RE.test(r.url)));
  return { id, aliases, summary: text.replace(/\s+/g, ' ').trim().slice(0, 200), severity, poc };
}

export function parseBatch(raw, count) {
  const results = Array.isArray(raw?.results) ? raw.results : [];
  return Array.from({ length: count }, (_, i) => {
    const vulns = results[i]?.vulns;
    return Array.isArray(vulns) ? vulns.map((v) => v?.id).filter((x) => typeof x === 'string' && x.length < 64).slice(0, 50) : [];
  });
}

export function parseKevIds(raw) {
  const list = Array.isArray(raw?.vulnerabilities) ? raw.vulnerabilities : [];
  return list.filter((v) => typeof v?.cveID === 'string' && /^CVE-\d{4}-\d{4,7}$/.test(v.cveID)).map((v) => ({ cve: v.cveID, added: String(v.dateAdded ?? '').slice(0, 10) }));
}

const SEV_POINTS = { CRITICAL: 40, HIGH: 30, MODERATE: 20, UNKNOWN: 15, LOW: 10 };
const TIER_POINTS = { 1: 15, 2: 5, 3: 0 };

export const relevance = ({ severity, kev, poc }, tier) => SEV_POINTS[severity] + (kev ? 30 : 0) + (poc ? 15 : 0) + (TIER_POINTS[tier] ?? 0);

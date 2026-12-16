// Pure JS CT & public IPv4/IPv6 helpers for Telegram Serverless (no URL / TextEncoder / Buffer).

const ROOT_DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const SUBDOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV6_RE = /^[0-9a-f:]{2,39}$/;
function parseIpv6(ip) {
  if (!IPV6_RE.test(ip) || ip.includes('%') || ip.includes('.')) return null;
  if ((ip.match(/::/g) || []).length > 1) return null;
  const compressed = ip.includes('::'), halves = ip.split('::');
  const left = halves[0] ? halves[0].split(':') : [], right = compressed && halves[1] ? halves[1].split(':') : [];
  if (left.concat(right).some((x) => !/^[0-9a-f]{1,4}$/.test(x))) return null;
  const missing = 8 - left.length - right.length;
  if (compressed ? missing < 1 : missing !== 0) return null;
  return [...left.map((x) => parseInt(x, 16)), ...Array(missing).fill(0), ...right.map((x) => parseInt(x, 16))];
}

export function normalizeRootDomain(raw) {
  const cleaned = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '')
    .replace(/^\*\./, '');
  if (!ROOT_DOMAIN_RE.test(cleaned)) return null;
  if (cleaned.endsWith('.local') || cleaned.endsWith('.internal') || cleaned === 'localhost') return null;
  return cleaned;
}

function isPrivateIpv4(a, b, c) {
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && (b === 0 || b === 2 || (b === 88 && c === 99) || b === 168)) return true;
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateIpv6(groups) {
  const first = groups[0], second = groups[1] || 0;
  if (groups.every((x) => x === 0) || groups.slice(0, 7).every((x) => x === 0) && groups[7] <= 1) return true;
  if ((first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80 || (first & 0xff00) === 0xff00) return true;
  if (first === 0x2001 && second === 0x0db8) return true;
  if (first === 0x2002 || first === 0x3fff) return true;
  if (first === 0x0064 && second === 0xff9b) return true;
  if (groups.slice(0, 5).every((x) => x === 0) && groups[5] === 0xffff) return true;
  return false;
}

/** Fail-closed public IPv4/IPv6 validator. Returns `{ ip, version }` or `{ error }`. */
export function validatePublicIp(raw) {
  const ip = String(raw || '').trim().toLowerCase();
  const v4 = IPV4_RE.exec(ip);
  if (v4) {
    const octs = [Number(v4[1]), Number(v4[2]), Number(v4[3]), Number(v4[4])];
    if (octs.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return { error: 'Invalid IPv4 address.' };
    if (isPrivateIpv4(octs[0], octs[1], octs[2])) return { error: 'Refused (fail-closed): private or reserved IPv4 address.' };
    return { ip, version: 4 };
  }
  if (ip.includes(':')) {
    const groups = parseIpv6(ip);
    if (!groups) return { error: 'Invalid IPv6 address.' };
    if (isPrivateIpv6(groups)) return { error: 'Refused (fail-closed): private, loopback, or reserved IPv6 address.' };
    return { ip, version: 6 };
  }
  return { error: 'Invalid IPv4 or IPv6 address.' };
}

export function parseCrtShEntries(payload, rootDomain, maxItems = 40) {
  if (!Array.isArray(payload)) return [];
  const seen = new Map();
  const suffix = `.${rootDomain}`;
  for (const row of payload) {
    if (!row || typeof row !== 'object') continue;
    const rawName = String(row.name_value || '');
    const issuer = String(row.issuer_name || 'unknown').slice(0, 120);
    for (const line of rawName.split(/\r?\n/)) {
      const candidate = line.trim().toLowerCase().replace(/^\*\./, '');
      if (!SUBDOMAIN_RE.test(candidate)) continue;
      if (candidate !== rootDomain && !candidate.endsWith(suffix)) continue;
      if (!seen.has(candidate)) {
        seen.set(candidate, issuer);
        if (seen.size >= maxItems) break;
      }
    }
    if (seen.size >= maxItems) break;
  }
  return Array.from(seen.entries()).map(([subdomain, issuer]) => ({ subdomain, issuer }));
}

export function parseRdapResponse(ip, version, data) {
  if (!data || typeof data !== 'object') {
    return { ip, version, verdict: 'unknown', org: 'Unknown', country: '-', handle: '-' };
  }
  const org = String(data.name || 'Unknown').slice(0, 100);
  const country = String(data.country || '-').slice(0, 8);
  const handle = String(data.handle || '-').slice(0, 48);
  const suspicious = /tor|bulletproof|proxy|vpn|scanner/i.test(org);
  const verdict = suspicious ? 'caution' : 'unknown';
  return { ip, version, verdict, org, country, handle };
}

export function makeId(len = 14) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let out = '';
  for (let i = 0; i < len; i++) out += alphabet[Math.floor(Math.random() * alphabet.length)];
  return out;
}

export function utcDayKey() {
  return new Date().toISOString().slice(0, 10);
}

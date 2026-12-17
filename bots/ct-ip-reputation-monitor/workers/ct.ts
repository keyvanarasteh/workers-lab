import { inAnyCidr, parseIp, PRIVATE_CIDRS, UserError } from '@workers-lab/engine';

const ROOT_DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const SUBDOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export interface CtSubdomainEntry {
  subdomain: string;
  issuer: string;
}

export interface IpReputationReport {
  ip: string;
  version: 4 | 6;
  verdict: 'clean' | 'caution' | 'unknown';
  org: string;
  country: string;
  cidr: string;
  handle: string;
  source: string;
}

export function normalizeRootDomain(raw: string): string {
  const cleaned = raw.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '').replace(/^\*\./, '');
  if (!ROOT_DOMAIN_RE.test(cleaned)) {
    throw new UserError('Invalid root domain (example: example.org).');
  }
  if (cleaned.endsWith('.local') || cleaned.endsWith('.internal') || cleaned === 'localhost') {
    throw new UserError('Private or local domains are not allowed.');
  }
  return cleaned;
}

/**
 * Validates that an input is a valid public IPv4 or IPv6 address.
 * Fail-closed: rejects malformed strings and all private/loopback/link-local/reserved CIDRs.
 */
export function validatePublicIp(raw: string): { ip: string; version: 4 | 6 } {
  const trimmed = raw.trim().toLowerCase();
  const parsed = parseIp(trimmed);
  if (!parsed) {
    throw new UserError('Invalid IPv4 or IPv6 address.');
  }
  const nonPublicCidrs = [...PRIVATE_CIDRS, '0.0.0.0/8', '100.64.0.0/10', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4', '::/128', '::ffff:0:0/96', '64:ff9b:1::/48', '100::/64', '2001:db8::/32', '2002::/16', '3fff::/20', 'ff00::/8'];
  if (inAnyCidr(trimmed, nonPublicCidrs)) {
    throw new UserError('Refused (fail-closed): private, loopback, or reserved IP addresses cannot be queried.');
  }
  return { ip: trimmed, version: parsed.v };
}

/** Parses crt.sh JSON output into deduplicated in-scope subdomains for `rootDomain`. */
export function parseCrtShEntries(payload: unknown, rootDomain: string, maxItems = 40): CtSubdomainEntry[] {
  if (!Array.isArray(payload)) return [];
  const seen = new Map<string, string>();
  const suffix = `.${rootDomain}`;

  for (const row of payload) {
    if (!row || typeof row !== 'object') continue;
    const rawName = String((row as Record<string, unknown>)['name_value'] ?? '');
    const issuer = String((row as Record<string, unknown>)['issuer_name'] ?? 'unknown').slice(0, 120);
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

export async function fetchCtSubdomains(rootDomain: string, maxItems = 40): Promise<CtSubdomainEntry[]> {
  const url = `https://crt.sh/?q=%25.${encodeURIComponent(rootDomain)}&output=json`;
  const res = await fetch(url, {
    headers: { Accept: 'application/json', 'User-Agent': 'workers-lab-ct-monitor/1.0' },
  });
  if (!res.ok) return [];
  const data = await res.json();
  return parseCrtShEntries(data, rootDomain, maxItems);
}

/** Parses public RDAP JSON response into a concise IP reputation & ownership summary. */
export function parseRdapResponse(ip: string, version: 4 | 6, data: unknown): IpReputationReport {
  if (!data || typeof data !== 'object') {
    return { ip, version, verdict: 'unknown', org: 'Unknown', country: '-', cidr: '-', handle: '-', source: 'rdap.org' };
  }
  const obj = data as Record<string, unknown>;
  const name = String(obj['name'] ?? 'Unknown').slice(0, 100);
  const country = String(obj['country'] ?? '-').slice(0, 8);
  const handle = String(obj['handle'] ?? '-').slice(0, 48);
  const startAddress = String(obj['startAddress'] ?? '');
  const endAddress = String(obj['endAddress'] ?? '');
  const cidr = startAddress && endAddress ? `${startAddress} - ${endAddress}` : '-';

  const statuses = Array.isArray(obj['status']) ? obj['status'].map((s) => String(s).toLowerCase()) : [];
  const suspiciousHint = /tor|bulletproof|proxy|vpn|scanner/i.test(name) || statuses.includes('inactive');
  const verdict: IpReputationReport['verdict'] = suspiciousHint ? 'caution' : 'unknown';

  return { ip, version, verdict, org: name, country, cidr, handle, source: 'rdap.org' };
}

export async function lookupPublicIpReputation(rawIp: string): Promise<IpReputationReport> {
  const { ip, version } = validatePublicIp(rawIp);
  const res = await fetch(`https://rdap.org/ip/${encodeURIComponent(ip)}`, {
    headers: { Accept: 'application/rdap+json, application/json', 'User-Agent': 'workers-lab-ct-monitor/1.0' },
  });
  if (!res.ok) {
    return { ip, version, verdict: 'unknown', org: 'RDAP unavailable', country: '-', cidr: '-', handle: '-', source: 'rdap.org' };
  }
  const data = await res.json();
  return parseRdapResponse(ip, version, data);
}

export function utcDayKey(tsSec = Math.floor(Date.now() / 1000)): string {
  return new Date(tsSec * 1000).toISOString().slice(0, 10);
}

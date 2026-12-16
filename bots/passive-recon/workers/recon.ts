import { isPublicTarget, UserError } from '@workers-lab/engine';

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function normalizeScopeDomain(raw: string): string {
  const cleaned = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!cleaned || cleaned.includes('://') || cleaned.includes('/') || cleaned.includes(':')) {
    throw new UserError('Provide a bare public domain (e.g. example.com), without scheme or port.');
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(cleaned)) {
    throw new UserError('IP literals are not allowed; provide an authorized public domain.');
  }
  if (!DOMAIN_RE.test(cleaned) || !isPublicTarget(`https://${cleaned}`)) {
    throw new UserError(`Target "${cleaned}" is not a valid public domain.`);
  }
  return cleaned;
}

export function isDomainInScope(domain: string, allowedDomains: string[]): boolean {
  if (!allowedDomains.length) return false;
  const target = domain.toLowerCase();
  return allowedDomains.some((raw) => {
    const allowed = raw.toLowerCase();
    return target === allowed || target.endsWith(`.${allowed}`);
  });
}

export function diffSubdomains(current: string[], previous: string[]): string[] {
  const prevSet = new Set(previous.map((s) => s.toLowerCase()));
  return current.filter((s) => !prevSet.has(s.toLowerCase()));
}

export async function fetchCtSubdomains(domain: string, fetchImpl: typeof fetch = fetch): Promise<string[]> {
  const res = await fetchImpl(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, {
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) return [];
  const rows = (await res.json()) as Array<{ name_value?: string }>;
  if (!Array.isArray(rows)) return [];
  const found = new Set<string>();
  for (const row of rows) {
    for (const line of String(row.name_value ?? '').split('\n')) {
      const host = line.trim().toLowerCase().replace(/^\*\./, '');
      if (host === domain || host.endsWith(`.${domain}`)) found.add(host);
    }
  }
  return [...found].sort().slice(0, 50);
}

interface DohResponse {
  AD?: boolean;
  Answer?: Array<{ data?: string }>;
}

async function queryDoh(name: string, type: string, fetchImpl: typeof fetch): Promise<DohResponse> {
  const res = await fetchImpl(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, {
    headers: { Accept: 'application/dns-json' },
  });
  if (!res.ok) return {};
  return (await res.json()) as DohResponse;
}

export interface DnsPosture {
  spf: boolean;
  dmarc: boolean;
  caa: boolean;
  dnssec: boolean;
  summary: string;
}

export async function fetchDnsPosture(domain: string, fetchImpl: typeof fetch = fetch): Promise<DnsPosture> {
  const [txt, dmarcRes, caaRes, dsRes] = await Promise.all([
    queryDoh(domain, 'TXT', fetchImpl),
    queryDoh(`_dmarc.${domain}`, 'TXT', fetchImpl),
    queryDoh(domain, 'CAA', fetchImpl),
    queryDoh(domain, 'DS', fetchImpl),
  ]);
  const spf = (txt.Answer ?? []).some((a) => String(a.data ?? '').toLowerCase().includes('v=spf1'));
  const dmarc = (dmarcRes.Answer ?? []).some((a) => String(a.data ?? '').toLowerCase().includes('v=dmarc1'));
  const caa = (caaRes.Answer?.length ?? 0) > 0;
  const dnssec = Boolean(dsRes.AD) || (dsRes.Answer?.length ?? 0) > 0;
  const summary = `SPF:${spf ? 'ok' : 'no'} DMARC:${dmarc ? 'ok' : 'no'} CAA:${caa ? 'ok' : 'no'} DNSSEC:${dnssec ? 'ok' : 'no'}`;
  return { spf, dmarc, caa, dnssec, summary };
}

export interface HeaderGrade {
  status: number;
  grade: string;
  missing: string[];
}

const SECURITY_HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
];

export async function gradeHttpHeaders(domain: string, fetchImpl: typeof fetch = fetch): Promise<HeaderGrade> {
  const res = await fetchImpl(`https://${domain}/`, { method: 'HEAD', redirect: 'manual' });
  const missing = SECURITY_HEADERS.filter((h) => !res.headers.get(h));
  const present = SECURITY_HEADERS.length - missing.length;
  const grade = present === 5 ? 'A' : present === 4 ? 'B' : present >= 2 ? 'C' : present === 1 ? 'D' : 'F';
  return { status: res.status, grade, missing };
}

export interface OsvResult {
  count: number;
  ids: string[];
}

export async function lookupOsv(
  ecosystem: string,
  pkg: string,
  version: string,
  fetchImpl: typeof fetch = fetch,
): Promise<OsvResult> {
  const res = await fetchImpl('https://api.osv.dev/v1/query', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ package: { name: pkg, ecosystem }, version }),
  });
  if (!res.ok) throw new UserError(`OSV.dev query failed (${res.status}).`);
  const data = (await res.json()) as { vulns?: Array<{ id?: string }> };
  const ids = (data.vulns ?? []).map((v) => String(v.id ?? '')).filter(Boolean).slice(0, 10);
  return { count: data.vulns?.length ?? 0, ids };
}

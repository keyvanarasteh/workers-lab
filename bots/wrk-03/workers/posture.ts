import { isPublicTarget, UserError } from '@workers-lab/engine';

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const DNS_TYPES = ['A', 'AAAA', 'MX', 'TXT', 'NS'] as const;

export function validatePublicDomain(raw: string): string {
  const cleaned = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!cleaned || cleaned.includes('://') || cleaned.includes('/') || cleaned.includes(':')) {
    throw new UserError('Provide a bare public domain (e.g. example.com).');
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(cleaned) || !DOMAIN_RE.test(cleaned) || !isPublicTarget(`https://${cleaned}`)) {
    throw new UserError(`Invalid or non-public domain: ${cleaned}`);
  }
  return cleaned;
}

export function diffDnsRecords(
  current: Record<string, string[]>,
  previous: Record<string, string[]>,
): { added: string[]; removed: string[]; summary: string } {
  const added: string[] = [];
  const removed: string[] = [];
  for (const t of DNS_TYPES) {
    const cur = new Set(current[t] ?? []);
    const prev = new Set(previous[t] ?? []);
    for (const v of cur) if (!prev.has(v)) added.push(`${t}:${v}`);
    for (const v of prev) if (!cur.has(v)) removed.push(`${t}:${v}`);
  }
  const summary = added.length || removed.length ? `+${added.length}/-${removed.length}` : 'unchanged';
  return { added, removed, summary };
}

export async function fetchDnsRecords(
  domain: string,
  fetchImpl: typeof fetch = fetch,
): Promise<Record<string, string[]>> {
  const out: Record<string, string[]> = {};
  await Promise.all(
    DNS_TYPES.map(async (type) => {
      const res = await fetchImpl(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}`, {
        headers: { Accept: 'application/dns-json' },
      });
      if (!res.ok) {
        out[type] = [];
        return;
      }
      const data = (await res.json()) as { Answer?: Array<{ data?: string }> };
      out[type] = (data.Answer ?? []).map((a) => String(a.data ?? '').trim()).filter(Boolean).sort();
    }),
  );
  return out;
}

export async function fetchTlsDaysRemaining(domain: string, fetchImpl: typeof fetch = fetch): Promise<number> {
  const res = await fetchImpl(`https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`, {
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) return -1;
  const rows = (await res.json()) as Array<{ not_after?: string }>;
  if (!Array.isArray(rows) || !rows.length) return -1;
  let maxMs = 0;
  for (const row of rows.slice(0, 20)) {
    const ms = Date.parse(String(row.not_after ?? ''));
    if (Number.isFinite(ms) && ms > maxMs) maxMs = ms;
  }
  if (!maxMs) return -1;
  return Math.floor((maxMs - Date.now()) / 86_400_000);
}

const HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
];

export async function gradeSecurityHeaders(
  domain: string,
  fetchImpl: typeof fetch = fetch,
): Promise<{ status: number; grade: string; missing: string[] }> {
  const res = await fetchImpl(`https://${domain}/`, { method: 'HEAD', redirect: 'manual' });
  const missing = HEADERS.filter((h) => !res.headers.get(h));
  const count = HEADERS.length - missing.length;
  const grade = count === 5 ? 'A' : count === 4 ? 'B' : count >= 2 ? 'C' : count === 1 ? 'D' : 'F';
  return { status: res.status, grade, missing };
}

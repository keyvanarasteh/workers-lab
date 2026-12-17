import { isPublicTarget } from '@workers-lab/engine';

export const UPSTREAM_DOH_URL = 'https://cloudflare-dns.com/dns-query';
export const ALLOWED_UPSTREAM_HOSTS = ['cloudflare-dns.com'] as const;
export const MAX_UPSTREAM_DNS_BYTES = 4_096;
export const DEFAULT_UPSTREAM_TIMEOUT_MS = 4_000;

export class UpstreamSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UpstreamSecurityError';
  }
}

export class UpstreamFetchError extends Error {
  constructor(
    message: string,
    readonly status = 502,
  ) {
    super(message);
    this.name = 'UpstreamFetchError';
  }
}

export interface UpstreamOptions {
  url?: string;
  timeoutMs?: number;
  fetcher?: typeof fetch;
}

/** SSRF guard: upstream DoH resolvers must pass `isPublicTarget()` and match the explicit host allowlist. */
export function isAllowedUpstreamUrl(rawUrl: string): boolean {
  if (!isPublicTarget(rawUrl)) return false;
  let u: URL;
  try {
    u = new URL(rawUrl.trim());
  } catch {
    return false;
  }
  if (u.protocol !== 'https:') return false;
  if (u.username || u.password) return false;
  if (u.port && u.port !== '443') return false;
  const host = u.hostname.toLowerCase();
  return ALLOWED_UPSTREAM_HOSTS.some((allowed) => allowed === host);
}

/** Forward an allowed RFC 8484 binary DNS wire query (`application/dns-message`) to the upstream resolver. */
export async function forwardDohWire(
  packet: Uint8Array,
  opts: UpstreamOptions = {},
): Promise<Uint8Array> {
  const targetUrl = opts.url ?? UPSTREAM_DOH_URL;
  if (!isAllowedUpstreamUrl(targetUrl)) {
    throw new UpstreamSecurityError(`Blocked disallowed upstream DoH target: ${targetUrl}`);
  }
  const timeoutMs = opts.timeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
  const fetcher = opts.fetcher ?? fetch;

  const res = await fetcher(targetUrl, {
    method: 'POST',
    headers: {
      'content-type': 'application/dns-message',
      accept: 'application/dns-message',
      'user-agent': 'workers-lab-doh-guard/1.0',
    },
    body: packet,
    redirect: 'manual',
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (res.status >= 300 && res.status < 400) {
    throw new UpstreamSecurityError(`Upstream DoH resolver attempted redirect (HTTP ${res.status})`);
  }
  if (!res.ok) {
    throw new UpstreamFetchError(`Upstream DoH wire resolver returned HTTP ${res.status}`, 502);
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.byteLength === 0 || buf.byteLength > MAX_UPSTREAM_DNS_BYTES) {
    throw new UpstreamFetchError('Upstream DoH wire response size out of bounds', 502);
  }
  return buf;
}

/** Forward an allowed DoH JSON query (`application/dns-json`) to the upstream resolver. */
export async function forwardDohJson(
  qname: string,
  qtype: number,
  opts: UpstreamOptions = {},
): Promise<Record<string, unknown>> {
  const baseUrl = opts.url ?? UPSTREAM_DOH_URL;
  if (!isAllowedUpstreamUrl(baseUrl)) {
    throw new UpstreamSecurityError(`Blocked disallowed upstream DoH target: ${baseUrl}`);
  }
  const timeoutMs = opts.timeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
  const fetcher = opts.fetcher ?? fetch;

  const url = new URL(baseUrl);
  url.searchParams.set('name', qname);
  url.searchParams.set('type', String(qtype));

  const res = await fetcher(url.toString(), {
    method: 'GET',
    headers: {
      accept: 'application/dns-json',
      'user-agent': 'workers-lab-doh-guard/1.0',
    },
    redirect: 'manual',
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (res.status >= 300 && res.status < 400) {
    throw new UpstreamSecurityError(`Upstream DoH resolver attempted redirect (HTTP ${res.status})`);
  }
  if (!res.ok) {
    throw new UpstreamFetchError(`Upstream DoH JSON resolver returned HTTP ${res.status}`, 502);
  }
  const body = (await res.json().catch(() => null)) as unknown;
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new UpstreamFetchError('Upstream DoH JSON response is malformed', 502);
  }
  return body as Record<string, unknown>;
}

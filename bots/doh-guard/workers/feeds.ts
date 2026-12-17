import { isPublicTarget } from '@workers-lab/engine';
import { normalizeDomain } from './policy';

export const ALLOWED_FEED_HOSTS = [
  'urlhaus.abuse.ch',
  'raw.githubusercontent.com',
  'pgl.yoyo.org',
  'big.oisd.nl',
] as const;

export interface ThreatFeedSpec {
  id: string;
  name: string;
  category: string;
  url: string;
}

export const CURATED_FEEDS: readonly ThreatFeedSpec[] = [
  {
    id: 'urlhaus-hosts',
    name: 'abuse.ch URLhaus Hosts',
    category: 'malware',
    url: 'https://urlhaus.abuse.ch/downloads/hostfile/',
  },
  {
    id: 'stevenblack-hosts',
    name: 'StevenBlack Unified Hosts',
    category: 'malware-ads',
    url: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
  },
  {
    id: 'yoyo-adservers',
    name: 'Peter Lowe Adservers',
    category: 'ads-trackers',
    url: 'https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext',
  },
];

export const DEFAULT_FEED_LIMITS = {
  maxBytes: 256 * 1024,
  maxLines: 4_000,
  maxDomains: 500,
  timeoutMs: 5_000,
} as const;

export class FeedSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FeedSecurityError';
  }
}

export interface FeedParseOptions {
  maxBytes?: number;
  maxLines?: number;
  maxDomains?: number;
}

export interface FeedParseResult {
  domains: string[];
  linesScanned: number;
  truncated: boolean;
}

export interface FeedFetchOptions extends FeedParseOptions {
  allowedHosts?: readonly string[];
  timeoutMs?: number;
  fetcher?: typeof fetch;
}

export interface FeedFetchResult extends FeedParseResult {
  feedId: string;
  category: string;
  url: string;
}

const SKIP_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'local',
  'broadcasthost',
  'ip6-localhost',
  'ip6-loopback',
  'ip6-localnet',
  'ip6-mcastprefix',
  'ip6-allnodes',
  'ip6-allrouters',
  'ip6-allhosts',
]);

const IP_TOKEN_RE = /^(?:0\.0\.0\.0|127\.0\.0\.1|::|::1)$/;

/**
 * SSRF guard for threat-feed URLs:
 * Must pass engine `isPublicTarget()`, use HTTPS without credentials, and match an allow-listed host.
 */
export function isAllowedFeedUrl(
  rawUrl: string,
  allowedHosts: readonly string[] = ALLOWED_FEED_HOSTS,
): boolean {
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
  return allowedHosts.some((allowed) => allowed.toLowerCase() === host);
}

function extractDomainCandidate(line: string): string | null {
  const noComment = line.split('#', 1)[0]?.trim() ?? '';
  if (!noComment || noComment.startsWith('!')) return null;

  // Support AdBlock-style `||domain.tld^`
  if (noComment.startsWith('||')) {
    const inner = noComment.slice(2).split('^', 1)[0]?.trim() ?? '';
    return normalizeDomain(inner);
  }

  const tokens = noComment.split(/\s+/);
  let candidate = tokens[0] ?? '';
  if (tokens.length >= 2 && IP_TOKEN_RE.test(candidate)) {
    candidate = tokens[1] ?? '';
  }
  if (!candidate || SKIP_HOSTS.has(candidate.toLowerCase())) return null;
  return normalizeDomain(candidate);
}

/**
 * Parse hosts-file or plain-domain threat lists with strict byte, line, and entry caps
 * so parsing always stays well inside Workers' 10 ms CPU and memory limits.
 */
export function parseThreatFeed(rawText: string, opts: FeedParseOptions = {}): FeedParseResult {
  const maxBytes = opts.maxBytes ?? DEFAULT_FEED_LIMITS.maxBytes;
  const maxLines = opts.maxLines ?? DEFAULT_FEED_LIMITS.maxLines;
  const maxDomains = opts.maxDomains ?? DEFAULT_FEED_LIMITS.maxDomains;

  let truncated = rawText.length > maxBytes;
  const bounded = truncated ? rawText.slice(0, maxBytes) : rawText;

  const unique = new Set<string>();
  let linesScanned = 0;
  let pos = 0;

  while (pos < bounded.length && linesScanned < maxLines && unique.size < maxDomains) {
    const nextNl = bounded.indexOf('\n', pos);
    const end = nextNl === -1 ? bounded.length : nextNl;
    const line = bounded.slice(pos, end).replace(/\r$/, '');
    pos = nextNl === -1 ? bounded.length : nextNl + 1;
    linesScanned += 1;

    const domain = extractDomainCandidate(line);
    if (domain) unique.add(domain);
  }

  if (pos < bounded.length) truncated = true;

  return {
    domains: [...unique],
    linesScanned,
    truncated,
  };
}

async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  if (!res.body) {
    const text = await res.text();
    return text.length > maxBytes ? text.slice(0, maxBytes) : text;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { value, done } = await reader.read();
      if (done || !value) break;
      const remaining = maxBytes - total;
      const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      chunks.push(slice);
      total += slice.byteLength;
      if (value.byteLength >= remaining) break;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(combined);
}

export async function fetchThreatFeed(
  feed: ThreatFeedSpec,
  opts: FeedFetchOptions = {},
): Promise<FeedFetchResult> {
  const allowedHosts = opts.allowedHosts ?? ALLOWED_FEED_HOSTS;
  if (!isAllowedFeedUrl(feed.url, allowedHosts)) {
    throw new FeedSecurityError(`Blocked non-allowlisted or non-public feed URL: ${feed.url}`);
  }

  const maxBytes = opts.maxBytes ?? DEFAULT_FEED_LIMITS.maxBytes;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_FEED_LIMITS.timeoutMs;
  const fetcher = opts.fetcher ?? fetch;

  const res = await fetcher(feed.url, {
    headers: { 'user-agent': 'workers-lab-doh-guard/1.0' },
    redirect: 'manual',
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (res.status >= 300 && res.status < 400) {
    throw new FeedSecurityError(`Threat feed attempted redirect (HTTP ${res.status})`);
  }
  if (!res.ok) {
    throw new Error(`Feed fetch failed (${feed.id}): HTTP ${res.status}`);
  }

  const text = await readBoundedText(res, maxBytes);
  const parsed = parseThreatFeed(text, {
    maxBytes,
    maxLines: opts.maxLines,
    maxDomains: opts.maxDomains,
  });

  return {
    feedId: feed.id,
    category: feed.category,
    url: feed.url,
    ...parsed,
  };
}

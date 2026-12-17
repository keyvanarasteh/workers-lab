import { fetch } from 'sdk';
import { normalizeDomain } from './policy.js';

export const ALLOWED_FEED_HOSTS = [
  'urlhaus.abuse.ch',
  'raw.githubusercontent.com',
  'pgl.yoyo.org',
  'big.oisd.nl',
];

export const CURATED_FEEDS = [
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
};

export class FeedSecurityError extends Error {
  constructor(message) {
    super(message);
    this.name = 'FeedSecurityError';
  }
}

const HTTPS_URL_RE = /^https:\/\/([A-Za-z0-9.-]+)(?::443)?(?:[/?#][^\s]*)?$/;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const PRIVATE_SUFFIX_RE = /\.(localhost|local|internal|lan|home|corp)$/;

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
 * Regex-based SSRF & allowlist check (Telegram Serverless documents no global `URL` constructor).
 * Rejects non-HTTPS, credentials, custom ports, IPv4/IPv6 literals, private suffixes, and non-allowlisted hosts.
 */
export function isAllowedFeedUrl(rawUrl, allowedHosts = ALLOWED_FEED_HOSTS) {
  if (typeof rawUrl !== 'string') return false;
  const trimmed = rawUrl.trim();
  const match = HTTPS_URL_RE.exec(trimmed);
  if (!match) return false;

  const host = (match[1] ?? '').toLowerCase();
  if (!host || host.startsWith('.') || host.endsWith('.') || host.includes('..')) return false;
  if (host === 'localhost' || PRIVATE_SUFFIX_RE.test(host)) return false;
  if (IPV4_RE.test(host) || !host.includes('.')) return false;

  return allowedHosts.some((allowed) => allowed.toLowerCase() === host);
}

function extractDomainCandidate(line) {
  const noComment = line.split('#', 1)[0]?.trim() ?? '';
  if (!noComment || noComment.startsWith('!')) return null;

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

export function parseThreatFeed(rawText, opts = {}) {
  const maxBytes = opts.maxBytes ?? DEFAULT_FEED_LIMITS.maxBytes;
  const maxLines = opts.maxLines ?? DEFAULT_FEED_LIMITS.maxLines;
  const maxDomains = opts.maxDomains ?? DEFAULT_FEED_LIMITS.maxDomains;

  const text = String(rawText ?? '');
  let truncated = text.length > maxBytes;
  const bounded = truncated ? text.slice(0, maxBytes) : text;

  const unique = new Set();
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

function bodyToText(raw) {
  if (typeof raw === 'string') return raw;
  if (Array.isArray(raw)) return raw.join('\n');
  if (raw && typeof raw === 'object' && Array.isArray(raw.domains)) return raw.domains.join('\n');
  return String(raw ?? '');
}

export async function fetchThreatFeed(feed, opts = {}) {
  const allowedHosts = opts.allowedHosts ?? ALLOWED_FEED_HOSTS;
  if (!isAllowedFeedUrl(feed?.url, allowedHosts)) {
    throw new FeedSecurityError(`Blocked non-allowlisted or non-public feed URL: ${feed?.url ?? ''}`);
  }

  const res = await fetch(feed.url, {
    headers: { 'user-agent': 'workers-lab-doh-guard-tgcloud/1.0' },
  });
  if (!res.ok) {
    throw new Error(`Feed fetch failed (${feed.id}): HTTP ${res.status}`);
  }

  const raw = typeof res.text === 'function' ? await res.text() : await res.json();
  const parsed = parseThreatFeed(bodyToText(raw), opts);
  return {
    feedId: feed.id,
    category: feed.category,
    url: feed.url,
    ...parsed,
  };
}

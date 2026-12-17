import { inAnyCidr, isPublicTarget, parseIp, PRIVATE_CIDRS } from '@workers-lab/engine';

export interface EgressRule {
  domain: string;
  action: 'allow' | 'block';
  expires_at: number | null;
}

export interface DohResult {
  status: 'ok' | 'failed' | 'skipped';
  ips: string[];
  rebinding: boolean;
}

export interface EgressEvaluation {
  verdict: 'allow' | 'block';
  reason: string;
  target: string;
  host: string;
  entropy: number;
  exfilScore: number;
  cost: number;
  dnsStatus: DohResult['status'];
  dnsIps: string[];
  matchedRule: string | null;
}

const RISKY_TLDS = new Set([
  'zip', 'mov', 'top', 'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'work', 'country', 'kim', 'men',
]);

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/** Normalize and validate an allow/block rule pattern (`example.com` or `*.example.com`). */
export function normalizeRuleDomain(raw: string): string | null {
  const s = raw.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0]?.replace(/\.$/, '') ?? '';
  if (!s || s.length > 253) return null;
  if (s.startsWith('*.')) {
    const base = s.slice(2);
    if (!DOMAIN_RE.test(base) || base.includes('xn--')) return null;
    return `*.${base}`;
  }
  if (!DOMAIN_RE.test(s) || s.includes('xn--')) return null;
  return s;
}

/** Extract normalized hostname and canonical target from a URL or bare hostname. */
export function parseTarget(raw: string): { target: string; host: string } | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512 || /\s/.test(trimmed)) return null;
  const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;
  let u: URL;
  try {
    u = new URL(candidate);
  } catch {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  if (u.username || u.password) return null;
  const host = u.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  if (!host || host.length > 253) return null;
  return { target: `${u.protocol}//${u.host}${u.pathname}`, host };
}

/** Shannon entropy in bits/char for a label or string. */
export function shannonEntropy(input: string): number {
  if (!input) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / input.length;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 100) / 100;
}

/** Detect punycode (`xn--`) or non-ASCII homograph labels. */
export function hasPunycodeOrNonAscii(raw: string, host: string): boolean {
  if (/[^\x20-\x7e]/.test(raw)) return true;
  return host.split('.').some((label) => label.startsWith('xn--'));
}

/** Score DNS tunneling / data exfiltration likelihood (0..100) from subdomain structure and entropy. */
export function scoreDnsExfiltration(host: string): { entropy: number; exfilScore: number; riskyTld: boolean } {
  const labels = host.split('.').filter(Boolean);
  const tld = labels[labels.length - 1] ?? '';
  const riskyTld = RISKY_TLDS.has(tld);
  const subLabels = labels.length > 2 ? labels.slice(0, -2) : [];
  if (subLabels.length === 0) {
    return { entropy: 0, exfilScore: riskyTld ? 20 : 0, riskyTld };
  }

  let maxEntropy = 0;
  let longestSub = 0;
  let hexOrEncodedHits = 0;
  for (const label of subLabels) {
    const e = shannonEntropy(label);
    if (e > maxEntropy) maxEntropy = e;
    if (label.length > longestSub) longestSub = label.length;
    if (label.length >= 16 && (/^[0-9a-f]+$/i.test(label) || /^[a-z0-9_-]{20,}$/i.test(label))) {
      hexOrEncodedHits += 1;
    }
  }

  let score = 0;
  if (longestSub >= 40) score += 45;
  else if (longestSub >= 28) score += 30;
  else if (longestSub >= 18) score += 15;

  if (maxEntropy >= 4.0 && longestSub >= 16) score += 35;
  else if (maxEntropy >= 3.5 && longestSub >= 14) score += 25;
  else if (maxEntropy >= 3.2 && longestSub >= 12) score += 10;

  if (subLabels.length >= 4) score += 20;
  else if (subLabels.length >= 3) score += 10;

  if (hexOrEncodedHits > 0) score += Math.min(25, hexOrEncodedHits * 15);
  if (host.length > 100) score += 15;
  if (riskyTld) score += 15;

  return { entropy: maxEntropy, exfilScore: Math.min(100, score), riskyTld };
}

/** Match a hostname against a rule (`example.com` exact or `*.example.com` subdomain/apex). */
export function matchRule(host: string, ruleDomain: string): boolean {
  if (ruleDomain.startsWith('*.')) {
    const base = ruleDomain.slice(2);
    return host === base || host.endsWith(`.${base}`);
  }
  return host === ruleDomain;
}

/** Passive DoH A-record lookup with DNS rebinding check against PRIVATE_CIDRS. */
export async function resolveDoh(host: string, fetcher: typeof fetch = fetch): Promise<DohResult> {
  try {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`;
    const res = await fetcher(url, {
      headers: { Accept: 'application/dns-json' },
      redirect: 'manual',
    });
    if (!res.ok) return { status: 'failed', ips: [], rebinding: false };
    const body = (await res.json()) as { Answer?: Array<{ type?: number; data?: string }> };
    const ips = (body.Answer ?? [])
      .filter((a) => a.type === 1 && typeof a.data === 'string' && parseIp(a.data))
      .map((a) => a.data!);
    const rebinding = ips.some((ip) => inAnyCidr(ip, PRIVATE_CIDRS));
    return { status: 'ok', ips: ips.slice(0, 8), rebinding };
  } catch {
    return { status: 'failed', ips: [], rebinding: false };
  }
}

/** Fail-closed egress policy evaluation combining SSRF, IP-literal, punycode, DoH, entropy, and rules. */
export async function evaluateEgress(
  rawTarget: string,
  rules: EgressRule[],
  now: number,
  opts: { quarantined?: boolean; fetcher?: typeof fetch } = {},
): Promise<EgressEvaluation> {
  const parsed = parseTarget(rawTarget);
  if (!parsed) {
    return {
      verdict: 'block',
      reason: 'invalid_target',
      target: rawTarget.trim().slice(0, 200),
      host: 'invalid',
      entropy: 0,
      exfilScore: 0,
      cost: 8,
      dnsStatus: 'skipped',
      dnsIps: [],
      matchedRule: null,
    };
  }

  const { target, host } = parsed;

  if (opts.quarantined) {
    return {
      verdict: 'block',
      reason: 'client_quarantined',
      target,
      host,
      entropy: 0,
      exfilScore: 0,
      cost: 10,
      dnsStatus: 'skipped',
      dnsIps: [],
      matchedRule: null,
    };
  }

  // 1. IP-literal block (private or public raw IP literals are disallowed in egress)
  if (parseIp(host)) {
    const isPrivate = inAnyCidr(host, PRIVATE_CIDRS);
    return {
      verdict: 'block',
      reason: isPrivate ? 'ssrf_private_ip' : 'ip_literal_blocked',
      target,
      host,
      entropy: 0,
      exfilScore: 0,
      cost: 10,
      dnsStatus: 'skipped',
      dnsIps: [host],
      matchedRule: null,
    };
  }

  // 2. SSRF guard on hostnames (localhost, .local, .internal, etc.)
  if (!isPublicTarget(target)) {
    return {
      verdict: 'block',
      reason: 'ssrf_private_target',
      target,
      host,
      entropy: 0,
      exfilScore: 0,
      cost: 10,
      dnsStatus: 'skipped',
      dnsIps: [],
      matchedRule: null,
    };
  }

  // 3. Punycode / IDN homograph block
  if (hasPunycodeOrNonAscii(rawTarget, host)) {
    return {
      verdict: 'block',
      reason: 'punycode_homograph',
      target,
      host,
      entropy: 0,
      exfilScore: 70,
      cost: 10,
      dnsStatus: 'skipped',
      dnsIps: [],
      matchedRule: null,
    };
  }

  // 4. Shannon entropy & DNS tunneling exfiltration score
  const { entropy, exfilScore, riskyTld } = scoreDnsExfiltration(host);

  // 5. Passive DoH resolution & DNS rebinding detection
  const doh = await resolveDoh(host, opts.fetcher);
  if (doh.rebinding) {
    return {
      verdict: 'block',
      reason: 'dns_rebinding',
      target,
      host,
      entropy,
      exfilScore: Math.max(exfilScore, 90),
      cost: 10,
      dnsStatus: doh.status,
      dnsIps: doh.ips,
      matchedRule: null,
    };
  }

  if (exfilScore >= 60) {
    return {
      verdict: 'block',
      reason: 'dns_tunnel_suspected',
      target,
      host,
      entropy,
      exfilScore,
      cost: 10,
      dnsStatus: doh.status,
      dnsIps: doh.ips,
      matchedRule: null,
    };
  }

  // 6. Active rules (block takes precedence over allow; fail-closed by default)
  const active = rules.filter((r) => r.expires_at === null || r.expires_at > now);
  const blockMatch = active.find((r) => r.action === 'block' && matchRule(host, r.domain));
  if (blockMatch) {
    return {
      verdict: 'block',
      reason: 'policy_blocked',
      target,
      host,
      entropy,
      exfilScore,
      cost: 8,
      dnsStatus: doh.status,
      dnsIps: doh.ips,
      matchedRule: blockMatch.domain,
    };
  }

  const allowMatch = active.find((r) => r.action === 'allow' && matchRule(host, r.domain));
  if (allowMatch) {
    const isWildcard = allowMatch.domain.startsWith('*.');
    const cost = isWildcard ? (riskyTld || exfilScore >= 25 ? 4 : 3) : 1;
    return {
      verdict: 'allow',
      reason: allowMatch.expires_at ? 'temp_allowlisted' : 'allowlisted',
      target,
      host,
      entropy,
      exfilScore,
      cost,
      dnsStatus: doh.status,
      dnsIps: doh.ips,
      matchedRule: allowMatch.domain,
    };
  }

  // Default fail-closed
  return {
    verdict: 'block',
    reason: 'not_allowlisted',
    target,
    host,
    entropy,
    exfilScore,
    cost: riskyTld ? 7 : 5,
    dnsStatus: doh.status,
    dnsIps: doh.ips,
    matchedRule: null,
  };
}

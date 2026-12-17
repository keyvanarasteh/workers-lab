import { fetch } from 'sdk';

const RISKY_TLDS = new Set([
  'zip', 'mov', 'top', 'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'work', 'country', 'kim', 'men',
]);

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function parseIpv4(host) {
  const m = IPV4_RE.exec(host);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  return parts.every((n) => n >= 0 && n <= 255) ? parts : null;
}

export function isIpLiteral(host) {
  if (parseIpv4(host)) return true;
  return host.includes(':');
}

export function isPrivateIp(host) {
  const ip = parseIpv4(host);
  if (ip) {
    const [a, b] = ip;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  const low = host.toLowerCase();
  if (low.includes(':')) {
    return low === '::1' || low === '::' || low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe80');
  }
  return false;
}

export function isPublicHost(host) {
  if (!host || host === 'localhost' || /\.(localhost|local|internal|lan|home|corp)$/.test(host)) return false;
  if (isIpLiteral(host)) return !isPrivateIp(host);
  return host.includes('.');
}

export function normalizeRuleDomain(raw) {
  const s = String(raw ?? '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].replace(/\.$/, '');
  if (!s || s.length > 253) return null;
  if (s.startsWith('*.')) {
    const base = s.slice(2);
    if (!DOMAIN_RE.test(base) || base.includes('xn--')) return null;
    return `*.${base}`;
  }
  if (!DOMAIN_RE.test(s) || s.includes('xn--')) return null;
  return s;
}

export function parseTarget(raw) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed || trimmed.length > 512 || /\s/.test(trimmed)) return null;
  const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;
  let u;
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

export function shannonEntropy(input) {
  if (!input) return 0;
  const freq = new Map();
  for (const ch of input) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / input.length;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 100) / 100;
}

export function hasPunycodeOrNonAscii(raw, host) {
  if (/[^\x20-\x7e]/.test(String(raw ?? ''))) return true;
  return host.split('.').some((label) => label.startsWith('xn--'));
}

export function scoreDnsExfiltration(host) {
  const labels = host.split('.').filter(Boolean);
  const tld = labels[labels.length - 1] ?? '';
  const riskyTld = RISKY_TLDS.has(tld);
  const subLabels = labels.length > 2 ? labels.slice(0, -2) : [];
  if (!subLabels.length) return { entropy: 0, exfilScore: riskyTld ? 20 : 0, riskyTld };

  let maxEntropy = 0;
  let longestSub = 0;
  let encodedHits = 0;
  for (const label of subLabels) {
    const e = shannonEntropy(label);
    if (e > maxEntropy) maxEntropy = e;
    if (label.length > longestSub) longestSub = label.length;
    if (label.length >= 16 && (/^[0-9a-f]+$/i.test(label) || /^[a-z0-9_-]{20,}$/i.test(label))) {
      encodedHits += 1;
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

  if (encodedHits > 0) score += Math.min(25, encodedHits * 15);
  if (host.length > 100) score += 15;
  if (riskyTld) score += 15;

  return { entropy: maxEntropy, exfilScore: Math.min(100, score), riskyTld };
}

export function matchRule(host, ruleDomain) {
  if (ruleDomain.startsWith('*.')) {
    const base = ruleDomain.slice(2);
    return host === base || host.endsWith(`.${base}`);
  }
  return host === ruleDomain;
}

export async function resolveDoh(host) {
  try {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`;
    const res = await fetch(url, { headers: { Accept: 'application/dns-json' } });
    if (!res?.ok) return { status: 'failed', ips: [], rebinding: false };
    const body = await res.json();
    const ips = (body?.Answer ?? [])
      .filter((a) => a.type === 1 && typeof a.data === 'string' && parseIpv4(a.data))
      .map((a) => a.data);
    const rebinding = ips.some((ip) => isPrivateIp(ip));
    return { status: 'ok', ips: ips.slice(0, 8), rebinding };
  } catch {
    return { status: 'failed', ips: [], rebinding: false };
  }
}

export async function evaluateEgress(rawTarget, rules, now, opts = {}) {
  const parsed = parseTarget(rawTarget);
  if (!parsed) {
    return {
      verdict: 'block', reason: 'invalid_target', target: String(rawTarget ?? '').trim().slice(0, 200),
      host: 'invalid', entropy: 0, exfilScore: 0, cost: 8, dnsStatus: 'skipped', dnsIps: [], matchedRule: null,
    };
  }
  const { target, host } = parsed;

  if (opts.quarantined) {
    return {
      verdict: 'block', reason: 'client_quarantined', target, host,
      entropy: 0, exfilScore: 0, cost: 10, dnsStatus: 'skipped', dnsIps: [], matchedRule: null,
    };
  }

  if (isIpLiteral(host)) {
    return {
      verdict: 'block', reason: isPrivateIp(host) ? 'ssrf_private_ip' : 'ip_literal_blocked',
      target, host, entropy: 0, exfilScore: 0, cost: 10, dnsStatus: 'skipped', dnsIps: [host], matchedRule: null,
    };
  }

  if (!isPublicHost(host)) {
    return {
      verdict: 'block', reason: 'ssrf_private_target', target, host,
      entropy: 0, exfilScore: 0, cost: 10, dnsStatus: 'skipped', dnsIps: [], matchedRule: null,
    };
  }

  if (hasPunycodeOrNonAscii(rawTarget, host)) {
    return {
      verdict: 'block', reason: 'punycode_homograph', target, host,
      entropy: 0, exfilScore: 70, cost: 10, dnsStatus: 'skipped', dnsIps: [], matchedRule: null,
    };
  }

  const { entropy, exfilScore, riskyTld } = scoreDnsExfiltration(host);
  const doh = await resolveDoh(host);
  if (doh.rebinding) {
    return {
      verdict: 'block', reason: 'dns_rebinding', target, host,
      entropy, exfilScore: Math.max(exfilScore, 90), cost: 10, dnsStatus: doh.status, dnsIps: doh.ips, matchedRule: null,
    };
  }
  if (exfilScore >= 60) {
    return {
      verdict: 'block', reason: 'dns_tunnel_suspected', target, host,
      entropy, exfilScore, cost: 10, dnsStatus: doh.status, dnsIps: doh.ips, matchedRule: null,
    };
  }

  const active = rules.filter((r) => r.expiresAt == null || r.expiresAt > now);
  const blockMatch = active.find((r) => r.action === 'block' && matchRule(host, r.domain));
  if (blockMatch) {
    return {
      verdict: 'block', reason: 'policy_blocked', target, host,
      entropy, exfilScore, cost: 8, dnsStatus: doh.status, dnsIps: doh.ips, matchedRule: blockMatch.domain,
    };
  }

  const allowMatch = active.find((r) => r.action === 'allow' && matchRule(host, r.domain));
  if (allowMatch) {
    const isWild = allowMatch.domain.startsWith('*.');
    const cost = isWild ? (riskyTld || exfilScore >= 25 ? 4 : 3) : 1;
    return {
      verdict: 'allow', reason: allowMatch.expiresAt ? 'temp_allowlisted' : 'allowlisted',
      target, host, entropy, exfilScore, cost, dnsStatus: doh.status, dnsIps: doh.ips, matchedRule: allowMatch.domain,
    };
  }

  return {
    verdict: 'block', reason: 'not_allowlisted', target, host,
    entropy, exfilScore, cost: riskyTld ? 7 : 5, dnsStatus: doh.status, dnsIps: doh.ips, matchedRule: null,
  };
}

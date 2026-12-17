import { UserError } from '@workers-lab/engine';
import type { DnsSinkholeMode } from './dns';

export type FirewallMode = 'normal' | 'strict' | 'lockdown';
export type SinkholeMode = DnsSinkholeMode;
export type RuleAction = 'block' | 'allow';
export type PolicyDecision = 'ALLOW' | 'SINKHOLE' | 'NXDOMAIN' | 'DENY';

export interface PolicyRule {
  domain: string;
  action: RuleAction;
  category: string;
  matchSubdomains: boolean;
}

export interface PolicySnapshot {
  mode: FirewallMode;
  sinkholeMode: SinkholeMode;
  rules: readonly PolicyRule[];
}

export interface PolicyVerdict {
  domain: string;
  decision: PolicyDecision;
  matchedRule: string | null;
  category: string | null;
  reason: string;
}

const NON_TLD_LABEL_RE = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?$/;
const TLD_LABEL_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$/;
const FORBIDDEN_HOST_CHARS_RE = /[\s/:?#@\\]/;

const STRICT_TRACKER_ROOTS = new Set([
  'doubleclick.net',
  'googlesyndication.com',
  'google-analytics.com',
  'googletagmanager.com',
  'googleadservices.com',
  'scorecardresearch.com',
  'taboola.com',
  'outbrain.com',
  'adnxs.com',
  'criteo.com',
  'rubiconproject.com',
  'pubmatic.com',
  'quantserve.com',
  'branch.io',
  'adjust.com',
  'appsflyer.com',
  'mixpanel.com',
  'segment.io',
  'hotjar.com',
]);

const STRICT_TRACKER_LABELS = new Set([
  'ad',
  'ads',
  'adserver',
  'adservice',
  'adsystem',
  'analytics',
  'beacon',
  'collect',
  'crashlytics',
  'metrics',
  'pagead',
  'pixel',
  'stats',
  'tagmanager',
  'telemetry',
  'track',
  'tracker',
  'tracking',
]);

const STRICT_TRACKER_PREFIXES = ['ad-', 'ads-', 'track-', 'telemetry-'] as const;

/**
 * Normalize and strictly validate a DNS domain name.
 * Rejects empty values, IP literals, single-label names (e.g. localhost), URLs, and oversized hostnames.
 */
export function normalizeDomain(raw: string): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || FORBIDDEN_HOST_CHARS_RE.test(trimmed)) return null;
  if (trimmed.startsWith('.') || trimmed.includes('..')) return null;

  const domain = trimmed.endsWith('.') ? trimmed.slice(0, -1) : trimmed;
  if (!domain || domain.length > 253) return null;

  const labels = domain.split('.');
  if (labels.length < 2) return null;

  for (let i = 0; i < labels.length; i++) {
    const label = labels[i]!;
    if (label.length === 0 || label.length > 63) return null;
    if (i === labels.length - 1) {
      if (!TLD_LABEL_RE.test(label)) return null;
    } else if (!NON_TLD_LABEL_RE.test(label)) {
      return null;
    }
  }
  return domain;
}

export function requireValidDomain(raw: string): string {
  const domain = normalizeDomain(raw);
  if (!domain) {
    throw new UserError('Please enter a valid domain name (for example: ads.example.com).');
  }
  return domain;
}

export function validateFirewallMode(raw: string): FirewallMode {
  const mode = raw.trim().toLowerCase();
  if (mode === 'normal' || mode === 'strict' || mode === 'lockdown') return mode;
  throw new UserError('Firewall mode must be one of: normal, strict, lockdown.');
}

export function validateSinkholeMode(raw: string): SinkholeMode {
  const mode = raw.trim().toLowerCase();
  if (mode === 'zero_ip' || mode === 'nxdomain') return mode;
  throw new UserError('Sinkhole mode must be one of: zero_ip, nxdomain.');
}

/** Label-boundary check: `sub.bad.com` matches `bad.com`, while `notbad.com` does not. */
export function domainMatchesRule(domain: string, ruleDomain: string, matchSubdomains: boolean): boolean {
  if (domain === ruleDomain) return true;
  return matchSubdomains && domain.endsWith(`.${ruleDomain}`);
}

/** Linear-time telemetry/ad/tracker heuristic used only when firewall mode is `strict`. */
export function matchStrictTrackerPattern(domain: string): string | null {
  const labels = domain.split('.');
  if (labels.length < 2) return null;

  for (const root of STRICT_TRACKER_ROOTS) {
    if (domainMatchesRule(domain, root, true)) return `strict:${root}`;
  }
  // Inspect host/subdomain labels (excluding TLD) for known telemetry/ad segments.
  for (let i = 0; i < labels.length - 1; i++) {
    const label = labels[i]!;
    if (STRICT_TRACKER_LABELS.has(label)) return `strict:label:${label}`;
    for (const prefix of STRICT_TRACKER_PREFIXES) {
      if (label.startsWith(prefix)) return `strict:prefix:${prefix}`;
    }
  }
  return null;
}

function sinkholeDecision(mode: SinkholeMode): 'SINKHOLE' | 'NXDOMAIN' {
  return mode === 'nxdomain' ? 'NXDOMAIN' : 'SINKHOLE';
}

function findBestRule(domain: string, rules: readonly PolicyRule[], action: RuleAction): PolicyRule | null {
  let best: PolicyRule | null = null;
  for (const rule of rules) {
    if (rule.action !== action) continue;
    const ruleDomain = normalizeDomain(rule.domain);
    if (!ruleDomain) continue;
    if (!domainMatchesRule(domain, ruleDomain, rule.matchSubdomains)) continue;
    if (!best || ruleDomain.length > best.domain.length) {
      best = { ...rule, domain: ruleDomain };
    }
  }
  return best;
}

/**
 * Layered firewall policy evaluation:
 * 1. Invalid domain -> DENY (fail closed)
 * 2. Explicit Allowlist -> ALLOW (overrides blocklist, strict, and lockdown)
 * 3. Lockdown mode -> default-deny (SINKHOLE / NXDOMAIN)
 * 4. Blocklist (exact + subdomain) and Strict tracker heuristics -> SINKHOLE / NXDOMAIN
 * 5. Otherwise -> ALLOW
 */
export function evaluatePolicy(rawDomain: string, snapshot: PolicySnapshot): PolicyVerdict {
  const domain = normalizeDomain(rawDomain);
  if (!domain) {
    return {
      domain: String(rawDomain ?? '').trim(),
      decision: 'DENY',
      matchedRule: null,
      category: 'invalid-domain',
      reason: 'Invalid or malformed domain name',
    };
  }

  const allowHit = findBestRule(domain, snapshot.rules, 'allow');
  if (allowHit) {
    return {
      domain,
      decision: 'ALLOW',
      matchedRule: allowHit.domain,
      category: allowHit.category,
      reason: `Allowed by explicit allowlist rule (${allowHit.domain})`,
    };
  }

  const blockDecision = sinkholeDecision(snapshot.sinkholeMode);

  if (snapshot.mode === 'lockdown') {
    return {
      domain,
      decision: blockDecision,
      matchedRule: 'mode:lockdown',
      category: 'lockdown',
      reason: 'Blocked by lockdown default-deny policy',
    };
  }

  const blockHit = findBestRule(domain, snapshot.rules, 'block');
  if (blockHit) {
    return {
      domain,
      decision: blockDecision,
      matchedRule: blockHit.domain,
      category: blockHit.category,
      reason: `Blocked by rule (${blockHit.domain})`,
    };
  }

  if (snapshot.mode === 'strict') {
    const strictPattern = matchStrictTrackerPattern(domain);
    if (strictPattern) {
      return {
        domain,
        decision: blockDecision,
        matchedRule: strictPattern,
        category: 'strict-tracker',
        reason: `Blocked by strict tracker heuristic (${strictPattern})`,
      };
    }
  }

  return {
    domain,
    decision: 'ALLOW',
    matchedRule: null,
    category: null,
    reason: 'No blocking policy matched',
  };
}

import { UserError } from './engine/validate.js';

const NON_TLD_LABEL_RE = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?$/;
const TLD_LABEL_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$/;
const FORBIDDEN_HOST_CHARS_RE = /[\s/:?#@\\]/;

const STRICT_TRACKER_ROOTS = [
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
];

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

const STRICT_TRACKER_PREFIXES = ['ad-', 'ads-', 'track-', 'telemetry-'];

/**
 * Normalize and strictly validate a DNS domain name.
 * Rejects empty values, IP literals, single-label names (e.g. localhost), URLs, and oversized hostnames.
 */
export function normalizeDomain(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || FORBIDDEN_HOST_CHARS_RE.test(trimmed)) return null;
  if (trimmed.startsWith('.') || trimmed.includes('..')) return null;

  const domain = trimmed.endsWith('.') ? trimmed.slice(0, -1) : trimmed;
  if (!domain || domain.length > 253) return null;

  const labels = domain.split('.');
  if (labels.length < 2) return null;

  for (let i = 0; i < labels.length; i++) {
    const label = labels[i];
    if (!label || label.length > 63) return null;
    if (i === labels.length - 1) {
      if (!TLD_LABEL_RE.test(label)) return null;
    } else if (!NON_TLD_LABEL_RE.test(label)) {
      return null;
    }
  }
  return domain;
}

export function requireValidDomain(raw) {
  const domain = normalizeDomain(raw);
  if (!domain) {
    throw new UserError('Please enter a valid domain name (for example: ads.example.com).');
  }
  return domain;
}

export function validateFirewallMode(raw) {
  const mode = String(raw ?? '').trim().toLowerCase();
  if (mode === 'normal' || mode === 'strict' || mode === 'lockdown') return mode;
  throw new UserError('Firewall mode must be one of: normal, strict, lockdown.');
}

export function validateSinkholeMode(raw) {
  const mode = String(raw ?? '').trim().toLowerCase();
  if (mode === 'zero_ip' || mode === 'nxdomain') return mode;
  throw new UserError('Sinkhole mode must be one of: zero_ip, nxdomain.');
}

/** Label-boundary check: `sub.bad.com` matches `bad.com`, while `notbad.com` does not. */
export function domainMatchesRule(domain, ruleDomain, matchSubdomains) {
  if (domain === ruleDomain) return true;
  return Boolean(matchSubdomains) && domain.endsWith(`.${ruleDomain}`);
}

export function matchStrictTrackerPattern(domain) {
  const labels = domain.split('.');
  if (labels.length < 2) return null;

  for (const root of STRICT_TRACKER_ROOTS) {
    if (domainMatchesRule(domain, root, true)) return `strict:${root}`;
  }
  for (let i = 0; i < labels.length - 1; i++) {
    const label = labels[i];
    if (STRICT_TRACKER_LABELS.has(label)) return `strict:label:${label}`;
    for (const prefix of STRICT_TRACKER_PREFIXES) {
      if (label.startsWith(prefix)) return `strict:prefix:${prefix}`;
    }
  }
  return null;
}

function sinkholeDecision(sinkholeMode) {
  return sinkholeMode === 'nxdomain' ? 'NXDOMAIN' : 'SINKHOLE';
}

function findBestRule(domain, rules, action) {
  let best = null;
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
 * Layered policy evaluation (mirrors Workers policy engine):
 * 1. Invalid domain -> DENY (fail closed)
 * 2. Explicit Allowlist -> ALLOW
 * 3. Lockdown mode -> default-deny (SINKHOLE / NXDOMAIN)
 * 4. Blocklist & Strict trackers -> SINKHOLE / NXDOMAIN
 * 5. Otherwise -> ALLOW
 */
export function evaluatePolicy(rawDomain, snapshot) {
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

  const rules = Array.isArray(snapshot?.rules) ? snapshot.rules : [];
  const mode = snapshot?.mode ?? 'normal';
  const sinkholeMode = snapshot?.sinkholeMode ?? 'zero_ip';

  const allowHit = findBestRule(domain, rules, 'allow');
  if (allowHit) {
    return {
      domain,
      decision: 'ALLOW',
      matchedRule: allowHit.domain,
      category: allowHit.category,
      reason: `Allowed by explicit allowlist rule (${allowHit.domain})`,
    };
  }

  const blockDecision = sinkholeDecision(sinkholeMode);

  if (mode === 'lockdown') {
    return {
      domain,
      decision: blockDecision,
      matchedRule: 'mode:lockdown',
      category: 'lockdown',
      reason: 'Blocked by lockdown default-deny policy',
    };
  }

  const blockHit = findBestRule(domain, rules, 'block');
  if (blockHit) {
    return {
      domain,
      decision: blockDecision,
      matchedRule: blockHit.domain,
      category: blockHit.category,
      reason: `Blocked by rule (${blockHit.domain})`,
    };
  }

  if (mode === 'strict') {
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

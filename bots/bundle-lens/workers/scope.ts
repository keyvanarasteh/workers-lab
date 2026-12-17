import { escapeHtml, inAnyCidr, isPublicTarget, normalizeUrl, parseIp, PRIVATE_CIDRS, UserError } from '@workers-lab/engine';

export const MAX_SCOPE_ENTRIES = 100;
const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/**
 * Normalizes and validates an allow-list scope rule (`app.example.com` or `*.example.com`).
 * Rejects empty values, URLs/ports/paths, bare wildcards, IPs, and private/internal domains.
 */
export function normalizeScopeRule(raw: string): string {
  const cleaned = raw.trim().toLowerCase().replace(/\.+$/, '');
  if (!cleaned || cleaned.length > 253) {
    throw new UserError('Scope domain must be 1–253 characters.');
  }
  if (/[\s/:?#@]/.test(cleaned)) {
    throw new UserError('Send a bare domain or wildcard like example.com or *.example.com (no scheme, port, or path).');
  }
  const wildcard = cleaned.startsWith('*.');
  if (cleaned.includes('*') && !wildcard) {
    throw new UserError('Only a leading wildcard (*.example.com) is supported.');
  }
  const baseHost = wildcard ? cleaned.slice(2) : cleaned;
  if (!baseHost || baseHost.includes('*') || parseIp(baseHost) || !DOMAIN_RE.test(baseHost)) {
    throw new UserError('Scope rule must be a valid public domain name (e.g. app.example.com or *.example.com).');
  }
  if (!isPublicTarget(`https://${baseHost}/`)) {
    throw new UserError(`Scope host "${escapeHtml(baseHost)}" is blocked as private or internal.`);
  }
  return wildcard ? `*.${baseHost}` : baseHost;
}

/** True when `host` matches an exact rule or subdomain wildcard (`*.example.com`). */
export function hostMatchesRule(host: string, rule: string): boolean {
  const h = host.trim().toLowerCase().replace(/\.+$/, '');
  const r = rule.trim().toLowerCase().replace(/\.+$/, '');
  if (!h || !r) return false;
  if (r.startsWith('*.')) {
    const suffix = r.slice(2);
    return h.length > suffix.length + 1 && h.endsWith(`.${suffix}`);
  }
  return h === r;
}

/** Fail-closed: returns false whenever `scopeRules` is empty or host does not match. */
export function isHostInScope(host: string, scopeRules: readonly string[]): boolean {
  if (!scopeRules.length) return false;
  return scopeRules.some((rule) => hostMatchesRule(host, rule));
}

/**
 * Normalizes a target URL and verifies SSRF protections (`isPublicTarget`) + scope allow-list.
 * Always fails closed when `scopeRules` is empty.
 */
export function validateTargetUrl(rawUrl: string, scopeRules: readonly string[]): { url: string; host: string } {
  if (!scopeRules.length) {
    throw new UserError('Scope allow-list is empty (fail-closed). Add an authorized domain with /scope add example.com.');
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 1024) {
    throw new UserError('Send a valid http(s) URL (max 1024 characters).');
  }
  const normalized = normalizeUrl(trimmed);
  if (!normalized) {
    throw new UserError('Send a valid http(s) URL without embedded credentials.');
  }
  if (!isPublicTarget(normalized)) {
    throw new UserError('Target blocked by SSRF guard (private, loopback, or internal address).');
  }
  const host = new URL(normalized).hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (parseIp(host) && inAnyCidr(host, PRIVATE_CIDRS)) {
    throw new UserError('Target blocked by SSRF guard (private IP range).');
  }
  if (!isHostInScope(host, scopeRules)) {
    throw new UserError(`Target host "${escapeHtml(host)}" is outside the authorized /scope allow-list.`);
  }
  return { url: normalized, host };
}

import { UserError } from './engine/validate.js';

export const MAX_SCOPE_ENTRIES = 100;

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const TRACKING_RE = /^(utm_[a-z]+|fbclid|gclid|mc_cid|mc_eid)$/i;

function parseIpv4Quad(host) {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const nums = [];
  for (const p of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

function isObfuscatedNumericHost(host) {
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(host)) return true;
  const parts = host.split('.');
  if (parts.length >= 2 && parts.length <= 4 && parts.every((p) => /^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(p))) {
    if (parts.length !== 4) return true;
    if (parts.some((p) => /^0x/i.test(p) || (p.length > 1 && p.startsWith('0')))) return true;
  }
  return false;
}

function isPrivateIpv4(octets) {
  const [a, b, c] = octets;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateIpv6(host) {
  if (!host.includes(':')) return false;
  const h = host.toLowerCase();
  if (h === '::' || h === '::1' || h === '0:0:0:0:0:0:0:1' || h === '0:0:0:0:0:0:0:0') return true;
  if (/^(?:fc|fd|fe[89ab])/i.test(h)) return true;
  if (h.startsWith('::ffff:')) {
    const tail = h.slice(7);
    const v4 = parseIpv4Quad(tail);
    if (v4) return isPrivateIpv4(v4);
    if (/^[0-9a-f]{1,4}:[0-9a-f]{1,4}$/.test(tail)) {
      const [hiHex, loHex] = tail.split(':');
      const hi = parseInt(hiHex, 16);
      const lo = parseInt(loHex, 16);
      return isPrivateIpv4([(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff]);
    }
    return true;
  }
  return false;
}

/** True when `host` is localhost, internal suffix, or a private/loopback/reserved IP literal. */
export function isPrivateOrInternalHost(rawHost) {
  const host = String(rawHost ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!host) return true;
  if (host === 'localhost' || /\.(localhost|local|internal|lan|home|corp)$/.test(host)) return true;
  if (isObfuscatedNumericHost(host)) return true;
  const ipv4 = parseIpv4Quad(host);
  if (ipv4) return isPrivateIpv4(ipv4);
  if (host.includes(':')) return isPrivateIpv6(host);
  return !host.includes('.');
}

/** Pure-JS HTTP(S) URL parser (no global URL class in tgcloud). */
export function parseHttpUrl(raw) {
  const s = String(raw ?? '').trim();
  if (!s || s.length > 1024 || /[\s\x00-\x1f\x7f\\]/.test(s)) return null;
  const match = /^(https?):\/\/([^/?#]+)(\/[^?#]*)?(\?[^#]*)?(?:#.*)?$/i.exec(s);
  if (!match) return null;

  const protocol = match[1].toLowerCase();
  const authority = match[2];
  if (!authority || authority.includes('@')) return null;

  let host = '';
  let port = '';
  if (authority.startsWith('[')) {
    const v6 = /^\[([0-9a-fA-F:]+)\](?::(\d{1,5}))?$/.exec(authority);
    if (!v6) return null;
    host = v6[1].toLowerCase();
    port = v6[2] ?? '';
  } else {
    const hp = /^([^:\[\]]+)(?::(\d{1,5}))?$/.exec(authority);
    if (!hp) return null;
    host = hp[1].toLowerCase().replace(/\.+$/, '');
    port = hp[2] ?? '';
  }

  if (!host) return null;
  if (port) {
    const pNum = Number(port);
    if (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535) return null;
    if ((protocol === 'http' && pNum === 80) || (protocol === 'https' && pNum === 443)) {
      port = '';
    }
  }

  const pathname = normalizePathname(match[3] || '/');
  const search = sortCleanSearch(match[4] || '');
  const hostFmt = host.includes(':') ? `[${host}]` : host;
  const origin = `${protocol}://${hostFmt}${port ? `:${port}` : ''}`;
  return { protocol, host, port, pathname, search, origin, href: `${origin}${pathname}${search}` };
}

function normalizePathname(rawPath) {
  const segments = String(rawPath || '/').split('/');
  const stack = [];
  const trailingSlash = rawPath.endsWith('/') && rawPath !== '/';
  for (const seg of segments) {
    if (!seg || seg === '.') continue;
    if (seg === '..') stack.pop();
    else stack.push(seg);
  }
  return '/' + stack.join('/') + (trailingSlash && stack.length ? '/' : '');
}

function sortCleanSearch(rawSearch) {
  if (!rawSearch || rawSearch === '?') return '';
  const pairs = rawSearch
    .slice(1)
    .split('&')
    .filter(Boolean)
    .map((part) => {
      const idx = part.indexOf('=');
      const k = idx === -1 ? part : part.slice(0, idx);
      const v = idx === -1 ? '' : part.slice(idx + 1);
      return { k, raw: idx === -1 ? `${k}=` : part, v };
    })
    .filter((entry) => !TRACKING_RE.test(entry.k));
  if (!pairs.length) return '';
  pairs.sort((a, b) => (a.k < b.k ? -1 : a.k > b.k ? 1 : a.v < b.v ? -1 : a.v > b.v ? 1 : 0));
  return '?' + pairs.map((p) => p.raw).join('&');
}

/** Resolves `href` (optionally relative to `baseHref`), strips fragments/tracking params, and sorts query. */
export function normalizeUrl(href, baseHref) {
  const s = String(href ?? '').trim();
  if (!s || /[\s\x00-\x1f\x7f\\]/.test(s)) return null;
  if (/^https?:\/\//i.test(s)) {
    const parsed = parseHttpUrl(s);
    return parsed ? parsed.href : null;
  }
  if (!baseHref) return null;
  const base = parseHttpUrl(baseHref);
  if (!base) return null;
  if (/^[a-z][a-z0-9+.-]*:/i.test(s)) return null;

  let resolved;
  if (s.startsWith('//')) {
    resolved = `${base.protocol}:${s}`;
  } else if (s.startsWith('/')) {
    resolved = `${base.origin}${s}`;
  } else if (s.startsWith('?')) {
    resolved = `${base.origin}${base.pathname}${s}`;
  } else if (s.startsWith('#')) {
    resolved = `${base.origin}${base.pathname}${base.search}`;
  } else {
    const slash = base.pathname.lastIndexOf('/');
    const dir = slash >= 0 ? base.pathname.slice(0, slash + 1) : '/';
    resolved = `${base.origin}${dir}${s}`;
  }
  const parsed = parseHttpUrl(resolved);
  return parsed ? parsed.href : null;
}

/** SSRF guard: only public http(s) targets. */
export function isPublicTarget(rawUrl) {
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed) return false;
  return !isPrivateOrInternalHost(parsed.host);
}

/** Normalizes and validates an allow-list rule (`app.example.com` or `*.example.com`). */
export function normalizeScopeRule(raw) {
  const cleaned = String(raw ?? '').trim().toLowerCase().replace(/\.+$/, '');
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
  if (!baseHost || baseHost.includes('*') || parseIpv4Quad(baseHost) || !DOMAIN_RE.test(baseHost)) {
    throw new UserError('Scope rule must be a valid public domain name (e.g. app.example.com or *.example.com).');
  }
  if (isPrivateOrInternalHost(baseHost)) {
    throw new UserError(`Scope host "${baseHost}" is blocked as private or internal.`);
  }
  return wildcard ? `*.${baseHost}` : baseHost;
}

export function hostMatchesRule(host, rule) {
  const h = String(host ?? '').trim().toLowerCase().replace(/\.+$/, '');
  const r = String(rule ?? '').trim().toLowerCase().replace(/\.+$/, '');
  if (!h || !r) return false;
  if (r.startsWith('*.')) {
    const suffix = r.slice(2);
    return h.length > suffix.length + 1 && h.endsWith(`.${suffix}`);
  }
  return h === r;
}

/** Fail-closed: false when `scopeRules` is empty or host does not match. */
export function isHostInScope(host, scopeRules) {
  if (!Array.isArray(scopeRules) || !scopeRules.length) return false;
  return scopeRules.some((rule) => hostMatchesRule(host, rule));
}

/** Normalizes target URL and validates scope + SSRF guards before any fetch. */
export function validateTargetUrl(rawUrl, scopeRules) {
  if (!Array.isArray(scopeRules) || !scopeRules.length) {
    throw new UserError('Scope allow-list is empty (fail-closed). Add an authorized domain with /scope add example.com.');
  }
  const trimmed = String(rawUrl ?? '').trim();
  if (!trimmed || trimmed.length > 1024) {
    throw new UserError('Send a valid http(s) URL (max 1024 characters).');
  }
  const parsed = parseHttpUrl(trimmed);
  if (!parsed) {
    throw new UserError('Send a valid http(s) URL without embedded credentials.');
  }
  if (isPrivateOrInternalHost(parsed.host)) {
    throw new UserError('Target blocked by SSRF guard (private, loopback, or internal address).');
  }
  if (!isHostInScope(parsed.host, scopeRules)) {
    throw new UserError(`Target host "${parsed.host}" is outside the authorized /scope allow-list.`);
  }
  return { url: parsed.href, host: parsed.host };
}

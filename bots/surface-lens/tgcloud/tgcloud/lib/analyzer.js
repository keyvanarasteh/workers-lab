import { fetch } from 'sdk';
import { UserError } from './engine/validate.js';

const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const LAB_RE = /^lab:[a-z0-9][a-z0-9._-]{1,48}$/;
const PRIVATE_SUFFIX_RE = /\.(localhost|local|internal|lan|home|corp)$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const URL_RE = /^(https?):\/\/([^/\s?#]+)([^\s#]*)?$/i;

const SCRIPT_GADGET_HOSTS = [
  'ajax.googleapis.com',
  'cdnjs.cloudflare.com',
  'cdn.jsdelivr.net',
  'unpkg.com',
  'raw.githubusercontent.com',
  'code.jquery.com',
];

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
  'x-auth-token',
  'x-secret-key',
  'x-access-token',
]);

const SESSION_COOKIE_RE = /(sess|sid|auth|token|jwt|csrf|xsrf|login|account|id)/i;

function isIpLiteral(s) {
  const m = IPV4_RE.exec(String(s ?? '').trim());
  if (m) return [m[1], m[2], m[3], m[4]].every((n) => Number(n) >= 0 && Number(n) <= 255);
  return String(s ?? '').includes(':');
}

function isPublicHost(host) {
  const h = String(host ?? '').trim().toLowerCase().replace(/\.$/, '');
  if (!h || h === 'localhost' || PRIVATE_SUFFIX_RE.test(h)) return false;
  if (isIpLiteral(h)) return false;
  return DOMAIN_RE.test(h);
}

export function normalizeScopeEntry(raw) {
  const s = String(raw ?? '').trim().toLowerCase().replace(/\.$/, '');
  if (!s) throw new UserError('Provide a scope entry (e.g. app.example.com, *.example.com, or lab:os-lab-vm).');
  if (s.startsWith('lab:')) {
    if (!LAB_RE.test(s)) throw new UserError('Invalid lab label. Use lab:<name>.');
    return { entry: s, kind: 'lab' };
  }
  if (s.includes('://') || s.includes('/') || s.includes('@')) {
    throw new UserError('Scope entry must be a bare domain, *.domain, or lab:<name>.');
  }
  if (s.startsWith('*.')) {
    const base = s.slice(2);
    if (!isPublicHost(base)) throw new UserError('Wildcard scope must reference a valid public domain.');
    return { entry: `*.${base}`, kind: 'wildcard' };
  }
  if (!isPublicHost(s)) throw new UserError('Private, loopback, IP literal, or invalid targets are blocked.');
  return { entry: s, kind: 'domain' };
}

/** Fail-closed scope matcher: empty scope ALWAYS returns false. */
export function isTargetInScope(target, scopeEntries) {
  if (!Array.isArray(scopeEntries) || scopeEntries.length === 0) return false;
  const host = String(target ?? '').trim().toLowerCase().replace(/\.$/, '');
  if (!host) return false;
  for (const raw of scopeEntries) {
    const entry = String(raw ?? '').trim().toLowerCase();
    if (entry === host) return true;
    if (entry.startsWith('*.')) {
      const base = entry.slice(2);
      if (host === base || host.endsWith(`.${base}`)) return true;
    }
  }
  return false;
}

/** Pure regex URL parser (tgcloud has no URL global) enforcing http(s), no credentials, and public hostname. */
export function parsePublicInspectUrl(raw) {
  const trimmed = String(raw ?? '').trim();
  const m = URL_RE.exec(trimmed);
  if (!m) throw new UserError('Invalid URL. Provide an http(s):// URL.');
  const scheme = m[1].toLowerCase();
  const authority = m[2];
  const rest = m[3] ?? '/';
  if (authority.includes('@')) throw new UserError('URLs with embedded credentials are not allowed.');
  const host = authority.split(':')[0].toLowerCase().replace(/^\[|\]$/g, '');
  if (!isPublicHost(host)) {
    throw new UserError('Refused: private, loopback, or IP-literal targets are blocked from cloud fetches.');
  }
  return { url: `${scheme}://${authority}${rest.startsWith('/') ? rest : `/${rest}`}`, host };
}

export function gradeFromScore(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

export function redactHeaders(headers) {
  const redacted = {};
  const setCookies = [];
  const leakedHeaderNames = [];
  for (const [rawKey, rawVal] of Object.entries(headers ?? {})) {
    const key = String(rawKey).trim().toLowerCase();
    if (!key) continue;
    const vals = Array.isArray(rawVal) ? rawVal.map(String) : [String(rawVal)];
    if (key === 'set-cookie') {
      for (const sc of vals) setCookies.push(sc);
      redacted['set-cookie'] = `[${vals.length} cookie(s) inspected; values redacted]`;
      continue;
    }
    const joined = vals.join(', ').trim();
    if (SENSITIVE_HEADER_NAMES.has(key) || /\b(?:eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}|Bearer\s+\S{8,}|sk_[a-zA-Z0-9]{12,})\b/.test(joined)) {
      leakedHeaderNames.push(key);
      redacted[key] = '[REDACTED]';
      continue;
    }
    redacted[key] = joined.slice(0, 512);
  }
  return { redacted, setCookies, leakedHeaderNames };
}

export function parseRawHeaders(raw) {
  const text = String(raw ?? '').trim();
  if (!text) throw new UserError('Paste HTTP response headers to analyze.');
  if (text.length > 10_000) throw new UserError('Header block too large (max 10,000 characters).');
  const out = {};
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || /^HTTP\/\d/i.test(trimmed)) continue;
    const colon = trimmed.indexOf(':');
    if (colon <= 0) continue;
    const name = trimmed.slice(0, colon).trim().toLowerCase();
    const val = trimmed.slice(colon + 1).trim();
    if (!name) continue;
    if (name === 'set-cookie') {
      if (Array.isArray(out[name])) out[name].push(val);
      else if (typeof out[name] === 'string') out[name] = [out[name], val];
      else out[name] = [val];
    } else {
      out[name] = val;
    }
  }
  if (Object.keys(out).length === 0) throw new UserError('No valid `Header-Name: value` lines found.');
  return out;
}

function parseCspDirectives(csp) {
  const map = new Map();
  for (const part of String(csp).split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const dir = tokens[0].toLowerCase();
    if (!map.has(dir)) map.set(dir, tokens.slice(1).map((t) => t.toLowerCase()));
  }
  return map;
}

export function analyzePassiveSurface(target, rawHeaders) {
  const { redacted, setCookies, leakedHeaderNames } = redactHeaders(rawHeaders);
  const findings = [];
  let score = 100;

  if (leakedHeaderNames.length > 0) {
    score -= 25;
    findings.push({
      code: 'SL-HDR-03',
      severity: 'CRITICAL',
      title: 'Sensitive credential/token header observed (redacted before storage)',
      detail: `Header(s) ${leakedHeaderNames.join(', ')} contained credential/token data; values were stripped.`,
      remediation: 'Never expose credentials in responses or client debug logs.',
    });
  }

  const csp = redacted['content-security-policy'];
  if (!csp) {
    score -= 25;
    findings.push({
      code: 'SL-CSP-01',
      severity: 'HIGH',
      title: 'Missing Content-Security-Policy (CSP)',
      detail: 'No CSP header present; XSS executes without browser script restrictions.',
      remediation: "Deploy nonce/strict-dynamic CSP with `object-src 'none'; base-uri 'none'; frame-ancestors 'none'`.",
    });
  } else {
    const dirs = parseCspDirectives(csp);
    const scriptSrc = dirs.get('script-src') ?? dirs.get('default-src') ?? [];
    const hasNonce = scriptSrc.some((t) => t.startsWith("'nonce-") || t.startsWith("'sha256-") || t.startsWith("'sha384-"));
    if (scriptSrc.includes("'unsafe-eval'") || (scriptSrc.includes("'unsafe-inline'") && !hasNonce)) {
      score -= 20;
      findings.push({
        code: 'SL-CSP-02',
        severity: 'HIGH',
        title: "Weak CSP script-src ('unsafe-inline' or 'unsafe-eval')",
        detail: `script-src permits ${scriptSrc.filter((t) => t === "'unsafe-inline'" || t === "'unsafe-eval'").join(', ')}.`,
        remediation: "Remove 'unsafe-inline'/'unsafe-eval' and adopt nonces or hashes.",
      });
    }
    if (scriptSrc.some((t) => t === '*' || t === 'data:' || t === 'blob:' || t === 'http:')) {
      score -= 20;
      findings.push({
        code: 'SL-CSP-03',
        severity: 'HIGH',
        title: 'Wildcard or data:/blob: scheme in CSP script-src',
        detail: 'script-src allows wildcard or unsafe URI schemes.',
        remediation: 'Remove *, data:, blob:, and http: from script-src.',
      });
    }
    const gadgets = SCRIPT_GADGET_HOSTS.filter((h) => scriptSrc.some((t) => t.includes(h)));
    if (gadgets.length > 0) {
      score -= 15;
      findings.push({
        code: 'SL-CSP-04',
        severity: 'MEDIUM',
        title: 'Potential CSP script-gadget / JSONP CDN bypass host allowed',
        detail: `script-src trusts known gadget CDN(s): ${gadgets.join(', ')}.`,
        remediation: 'Pin self-hosted scripts or enforce SRI + strict-dynamic.',
      });
    }
    const missing = ['object-src', 'base-uri', 'frame-ancestors'].filter((d) => !dirs.has(d));
    if (missing.length > 0) {
      score -= 10;
      findings.push({
        code: 'SL-CSP-05',
        severity: 'MEDIUM',
        title: `CSP missing hardening directives (${missing.join(', ')})`,
        detail: `Missing ${missing.join(', ')} directives.`,
        remediation: "Add `object-src 'none'; base-uri 'none'; frame-ancestors 'self'`.",
      });
    }
  }

  const acao = redacted['access-control-allow-origin'];
  const acac = (redacted['access-control-allow-credentials'] ?? '').toLowerCase() === 'true';
  const vary = (redacted['vary'] ?? '').toLowerCase();
  if (acao && acac && (acao === '*' || acao === 'null')) {
    score -= 30;
    findings.push({
      code: 'SL-CORS-01',
      severity: 'CRITICAL',
      title: `Dangerous credentialed CORS (ACAO: ${acao} + ACAC: true)`,
      detail: 'Cross-origin callers can read authenticated responses.',
      remediation: 'Validate Origin against an exact allow-list; never trust `*` or `null` with credentials.',
    });
  } else if (acao && acao !== '*' && !vary.includes('origin')) {
    score -= 10;
    findings.push({
      code: 'SL-CORS-02',
      severity: 'MEDIUM',
      title: 'Dynamic CORS origin without Vary: Origin',
      detail: `ACAO (${acao}) lacks Vary: Origin.`,
      remediation: 'Add `Vary: Origin`.',
    });
  }
  if (!redacted['cross-origin-opener-policy'] && !redacted['cross-origin-resource-policy']) {
    score -= 5;
    findings.push({
      code: 'SL-CORS-03',
      severity: 'LOW',
      title: 'Missing Cross-Origin Isolation headers (COOP / CORP)',
      detail: 'No COOP or CORP header present.',
      remediation: 'Add COOP: same-origin and CORP: same-site.',
    });
  }

  const cookieFlags = [];
  for (const rawCookie of setCookies) {
    const parts = rawCookie.split(';').map((p) => p.trim()).filter(Boolean);
    if (!parts.length) continue;
    const eqIdx = parts[0].indexOf('=');
    const name = (eqIdx > 0 ? parts[0].slice(0, eqIdx) : parts[0]).trim().slice(0, 64);
    const attrs = parts.slice(1).map((a) => a.toLowerCase());
    const hasHttpOnly = attrs.includes('httponly');
    const hasSecure = attrs.includes('secure');
    const sameSite = attrs.find((a) => a.startsWith('samesite='));
    const domainAttr = attrs.find((a) => a.startsWith('domain='));
    cookieFlags.push({ name, flags: attrs.map((a) => a.split('=')[0]) });

    if (SESSION_COOKIE_RE.test(name) && !hasHttpOnly) {
      score -= 15;
      findings.push({
        code: 'SL-CK-01',
        severity: 'HIGH',
        title: `Session cookie "${name}" missing HttpOnly`,
        detail: 'Readable by JavaScript during XSS.',
        remediation: `Set HttpOnly on "${name}".`,
      });
    }
    if (!hasSecure) {
      score -= 15;
      findings.push({
        code: 'SL-CK-02',
        severity: 'HIGH',
        title: `Cookie "${name}" missing Secure flag`,
        detail: 'May leak over plaintext HTTP.',
        remediation: `Add Secure to "${name}".`,
      });
    }
    if (!sameSite || (sameSite === 'samesite=none' && !hasSecure)) {
      score -= 10;
      findings.push({
        code: 'SL-CK-03',
        severity: 'MEDIUM',
        title: `Cookie "${name}" missing or unsafe SameSite attribute`,
        detail: `SameSite=${sameSite ?? 'unset'}.`,
        remediation: `Set SameSite=Lax or Strict on "${name}".`,
      });
    }
    if (domainAttr && domainAttr.includes('=.')) {
      score -= 5;
      findings.push({
        code: 'SL-CK-04',
        severity: 'MEDIUM',
        title: `Cookie "${name}" scoped broadly across subdomains`,
        detail: `Broad Domain (${domainAttr}).`,
        remediation: 'Omit Domain and prefer `__Host-` prefix.',
      });
    }
  }

  if (!redacted['strict-transport-security'] || (redacted['x-content-type-options'] ?? '').toLowerCase() !== 'nosniff') {
    score -= 10;
    findings.push({
      code: 'SL-HDR-01',
      severity: 'MEDIUM',
      title: 'Missing HSTS or X-Content-Type-Options: nosniff',
      detail: 'Transport/MIME hardening headers incomplete.',
      remediation: 'Enable HSTS and X-Content-Type-Options: nosniff.',
    });
  }
  const leaky = ['x-powered-by', 'x-aspnet-version'].filter((k) => Boolean(redacted[k]));
  if (redacted['server'] && /\d+\.\d+/.test(redacted['server'])) leaky.push('server');
  if (leaky.length > 0) {
    score -= 5;
    findings.push({
      code: 'SL-HDR-02',
      severity: 'LOW',
      title: 'Passive technology version disclosure in response headers',
      detail: `Disclosed: ${leaky.join(', ')}.`,
      remediation: 'Strip version banners at edge/proxy.',
    });
  }

  const finalScore = Math.max(0, Math.min(100, score));
  return { target, score: finalScore, grade: gradeFromScore(finalScore), redactedHeaders: redacted, cookieFlags, findings };
}

export async function fetchPassiveHeaders(url) {
  const { url: safeUrl } = parsePublicInspectUrl(url);
  const res = await fetch(safeUrl, { method: 'GET' });
  const out = {};
  if (res?.headers && typeof res.headers.forEach === 'function') {
    res.headers.forEach((value, key) => {
      const k = key.toLowerCase();
      if (k === 'set-cookie') out[k] = Array.isArray(out[k]) ? [...out[k], value] : [value];
      else out[k] = value;
    });
    return out;
  }
  // Support test fake-sdk JSON header fixtures
  if (res?.ok && typeof res.json === 'function') {
    const body = await res.json();
    if (body && typeof body === 'object' && body.headers && typeof body.headers === 'object') {
      return body.headers;
    }
  }
  return out;
}

export function buildFindingReportMarkdown(target, score, grade, findings) {
  const safe = (s) => String(s ?? '').replace(/[`<>]/g, '');
  const lines = [
    `# Surface Lens Passive Pentest Report — ${safe(target)}`,
    '',
    `- **Surface Hardening Score:** ${score}/100 (Grade ${grade})`,
    '- **Mode:** Passive / Scope-Gated Only (values redacted)',
    `- **Findings Count:** ${findings.length}`,
    '',
    '## Findings',
    '',
  ];
  if (!findings.length) {
    lines.push('No passive CSP, CORS, cookie, or header exposure findings recorded.');
  } else {
    for (const f of findings) {
      lines.push(`### [${f.severity}] ${f.code} — ${safe(f.title)}${f.status ? ` (${f.status})` : ''}`);
      lines.push(`- **Detail:** ${safe(f.detail)}`);
      lines.push(`- **Remediation:** ${safe(f.remediation)}`);
      lines.push('');
    }
  }
  return lines.join('\n');
}

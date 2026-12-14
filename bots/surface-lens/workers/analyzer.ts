import { isPublicTarget, normalizeUrl, parseIp, UserError } from '@workers-lab/engine';

export type ScopeKind = 'domain' | 'wildcard' | 'lab';
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface ParsedScopeEntry {
  entry: string;
  kind: ScopeKind;
}

export interface SurfaceFinding {
  code: string;
  severity: Severity;
  title: string;
  detail: string;
  remediation: string;
}

export interface SurfaceReport {
  target: string;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  redactedHeaders: Record<string, string>;
  cookieFlags: Array<{ name: string; flags: string[] }>;
  findings: SurfaceFinding[];
}

const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const LAB_RE = /^lab:[a-z0-9][a-z0-9._-]{1,48}$/;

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

/**
 * Normalizes and validates an authorized scope entry:
 * - Public domain: `app.example.com`
 * - Public wildcard subdomain: `*.example.com`
 * - Local os-lab target label (ingest-only): `lab:dvwa-vm`
 */
export function normalizeScopeEntry(raw: string): ParsedScopeEntry {
  const s = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!s) throw new UserError('Provide a scope entry (e.g. app.example.com, *.example.com, or lab:os-lab-vm).');

  if (s.startsWith('lab:')) {
    if (!LAB_RE.test(s)) {
      throw new UserError('Invalid lab label. Use lab:<name> (lowercase letters, digits, ., _, -).');
    }
    return { entry: s, kind: 'lab' };
  }

  if (s.includes('://') || s.includes('/') || s.includes('@')) {
    throw new UserError('Scope entry must be a bare domain, *.domain, or lab:<name> (no URL scheme or path).');
  }

  if (s.startsWith('*.')) {
    const base = s.slice(2);
    if (!DOMAIN_RE.test(base) || parseIp(base) || !isPublicTarget(`https://${base}/`)) {
      throw new UserError('Wildcard scope must reference a valid public domain (e.g. *.example.com).');
    }
    return { entry: `*.${base}`, kind: 'wildcard' };
  }

  if (parseIp(s)) throw new UserError('Raw IP literals are not allowed in cloud scope; use a domain or lab:<name>.');
  if (!DOMAIN_RE.test(s) || !isPublicTarget(`https://${s}/`)) {
    throw new UserError('Private, loopback, or invalid targets are blocked.');
  }
  return { entry: s, kind: 'domain' };
}

/** Fail-closed host matcher: empty scope ALWAYS returns false. */
export function isTargetInScope(target: string, scopeEntries: readonly string[]): boolean {
  if (!scopeEntries.length) return false;
  const host = target.trim().toLowerCase().replace(/\.$/, '');
  if (!host) return false;
  for (const raw of scopeEntries) {
    const entry = raw.trim().toLowerCase();
    if (entry === host) return true;
    if (entry.startsWith('*.')) {
      const base = entry.slice(2);
      if (host === base || host.endsWith(`.${base}`)) return true;
    }
  }
  return false;
}

/** Validates a URL intended for a passive single-GET cloud inspection. */
export function parsePublicInspectUrl(raw: string): { url: string; host: string } {
  const normalized = normalizeUrl(raw);
  if (!normalized) throw new UserError('Invalid URL. Provide an http(s):// URL with no embedded credentials.');
  if (!isPublicTarget(normalized)) {
    throw new UserError('Refused: private, loopback, or RFC1918 targets are blocked from cloud fetches (use os-lab /ingest for local VMs).');
  }
  const u = new URL(normalized);
  const host = u.hostname.toLowerCase();
  if (parseIp(host)) throw new UserError('Refused: IP literals are not permitted for passive cloud inspection.');
  return { url: normalized, host };
}

export function gradeFromScore(score: number): 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

/** Redacts all sensitive header values and strips Set-Cookie values so zero secrets are ever persisted. */
export function redactHeaders(headers: Record<string, string | string[]>): {
  redacted: Record<string, string>;
  setCookies: string[];
  leakedHeaderNames: string[];
} {
  const redacted: Record<string, string> = {};
  const setCookies: string[] = [];
  const leakedHeaderNames: string[] = [];

  for (const [rawKey, rawVal] of Object.entries(headers)) {
    const key = rawKey.trim().toLowerCase();
    if (!key) continue;
    const vals = Array.isArray(rawVal) ? rawVal.map(String) : [String(rawVal)];

    if (key === 'set-cookie') {
      for (const sc of vals) {
        setCookies.push(sc);
      }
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

/** Parses raw HTTP response header text (offline Mini App sandbox or os-lab paste). */
export function parseRawHeaders(raw: string): Record<string, string | string[]> {
  const text = raw.trim();
  if (!text) throw new UserError('Paste HTTP response headers to analyze.');
  if (text.length > 10_000) throw new UserError('Header block too large (max 10,000 characters).');

  const out: Record<string, string | string[]> = {};
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || /^HTTP\/\d/i.test(trimmed)) continue;
    const colon = trimmed.indexOf(':');
    if (colon <= 0) continue;
    const name = trimmed.slice(0, colon).trim().toLowerCase();
    const val = trimmed.slice(colon + 1).trim();
    if (!name) continue;
    if (name === 'set-cookie') {
      const existing = out[name];
      if (Array.isArray(existing)) existing.push(val);
      else if (typeof existing === 'string') out[name] = [existing, val];
      else out[name] = [val];
    } else {
      out[name] = val;
    }
  }
  if (Object.keys(out).length === 0) {
    throw new UserError('No valid `Header-Name: value` lines found.');
  }
  return out;
}

function parseCspDirectives(csp: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const part of csp.split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const dir = tokens[0]!.toLowerCase();
    if (!map.has(dir)) map.set(dir, tokens.slice(1).map((t) => t.toLowerCase()));
  }
  return map;
}

/**
 * Deterministic passive web surface analyzer (CSP bypass gadgets, CORS, redacted Set-Cookie flags, info leaks).
 */
export function analyzePassiveSurface(target: string, rawHeaders: Record<string, string | string[]>): SurfaceReport {
  const { redacted, setCookies, leakedHeaderNames } = redactHeaders(rawHeaders);
  const findings: SurfaceFinding[] = [];
  let score = 100;

  // 1. Secret/token exposure in captured passive snapshot
  if (leakedHeaderNames.length > 0) {
    score -= 25;
    findings.push({
      code: 'SL-HDR-03',
      severity: 'CRITICAL',
      title: 'Sensitive credential/token header observed (redacted before storage)',
      detail: `Header(s) ${leakedHeaderNames.join(', ')} contained credential or token material; values were stripped automatically.`,
      remediation: 'Never expose credentials in cacheable responses or client-side debug logs.',
    });
  }

  // 2. Content-Security-Policy & bypass gadget analysis
  const csp = redacted['content-security-policy'];
  if (!csp) {
    score -= 25;
    findings.push({
      code: 'SL-CSP-01',
      severity: 'HIGH',
      title: 'Missing Content-Security-Policy (CSP)',
      detail: 'No CSP header present; reflected or DOM XSS executes without browser script restrictions.',
      remediation: "Deploy a nonce/strict-dynamic CSP with `object-src 'none'; base-uri 'none'; frame-ancestors 'none'`.",
    });
  } else {
    const dirs = parseCspDirectives(csp);
    const scriptSrc = dirs.get('script-src') ?? dirs.get('default-src') ?? [];
    const hasNonceOrHash = scriptSrc.some((t) => t.startsWith("'nonce-") || t.startsWith("'sha256-") || t.startsWith("'sha384-"));

    if (scriptSrc.includes("'unsafe-eval'") || (scriptSrc.includes("'unsafe-inline'") && !hasNonceOrHash)) {
      score -= 20;
      findings.push({
        code: 'SL-CSP-02',
        severity: 'HIGH',
        title: "Weak CSP script-src ('unsafe-inline' or 'unsafe-eval')",
        detail: `script-src permits ${scriptSrc.filter((t) => t === "'unsafe-inline'" || t === "'unsafe-eval'").join(', ')}, defeating XSS mitigation.`,
        remediation: "Remove 'unsafe-inline' and 'unsafe-eval'; migrate to cryptographic nonces or hashes.",
      });
    }

    if (scriptSrc.some((t) => t === '*' || t === 'data:' || t === 'blob:' || t === 'http:')) {
      score -= 20;
      findings.push({
        code: 'SL-CSP-03',
        severity: 'HIGH',
        title: 'Wildcard or data:/blob: scheme in CSP script-src',
        detail: `script-src allows overly permissive script loading (${scriptSrc.filter((t) => ['*', 'data:', 'blob:', 'http:'].includes(t)).join(', ')}).`,
        remediation: 'Remove wildcard and data:/blob:/http: sources from script-src.',
      });
    }

    const gadgetMatches = SCRIPT_GADGET_HOSTS.filter((h) => scriptSrc.some((t) => t.includes(h)));
    if (gadgetMatches.length > 0) {
      score -= 15;
      findings.push({
        code: 'SL-CSP-04',
        severity: 'MEDIUM',
        title: 'Potential CSP script-gadget / JSONP CDN bypass host allowed',
        detail: `script-src trusts public CDN(s) known to host JSONP/script gadgets: ${gadgetMatches.join(', ')}.`,
        remediation: 'Host pinned scripts on self or enforce SRI + strict-dynamic instead of broad CDN allow-lists.',
      });
    }

    const missingGuards: string[] = [];
    if (!dirs.has('object-src')) missingGuards.push('object-src');
    if (!dirs.has('base-uri')) missingGuards.push('base-uri');
    if (!dirs.has('frame-ancestors')) missingGuards.push('frame-ancestors');
    if (missingGuards.length > 0) {
      score -= 10;
      findings.push({
        code: 'SL-CSP-05',
        severity: 'MEDIUM',
        title: `CSP missing hardening directives (${missingGuards.join(', ')})`,
        detail: `Missing ${missingGuards.join(', ')} leaves plugin, base-tag hijacking, or clickjacking gaps.`,
        remediation: "Add `object-src 'none'; base-uri 'none'; frame-ancestors 'self'`.",
      });
    }
  }

  // 3. CORS & Cross-Origin isolation analysis
  const acao = redacted['access-control-allow-origin'];
  const acac = (redacted['access-control-allow-credentials'] ?? '').toLowerCase() === 'true';
  const vary = (redacted['vary'] ?? '').toLowerCase();

  if (acao && acac && (acao === '*' || acao === 'null')) {
    score -= 30;
    findings.push({
      code: 'SL-CORS-01',
      severity: 'CRITICAL',
      title: `Dangerous credentialed CORS (ACAO: ${acao} + ACAC: true)`,
      detail: 'Cross-origin callers or sandboxed iframes can read authenticated responses.',
      remediation: 'Match Origin against an exact server-side allow-list; never trust `null` or `*` with credentials.',
    });
  } else if (acao && acao !== '*' && !vary.includes('origin')) {
    score -= 10;
    findings.push({
      code: 'SL-CORS-02',
      severity: 'MEDIUM',
      title: 'Dynamic CORS origin without Vary: Origin',
      detail: `ACAO (${acao}) is set without Vary: Origin, risking shared cache poisoning across origins.`,
      remediation: 'Always send `Vary: Origin` when returning a specific Access-Control-Allow-Origin value.',
    });
  }

  if (!redacted['cross-origin-opener-policy'] && !redacted['cross-origin-resource-policy']) {
    score -= 5;
    findings.push({
      code: 'SL-CORS-03',
      severity: 'LOW',
      title: 'Missing Cross-Origin Isolation headers (COOP / CORP)',
      detail: 'Neither Cross-Origin-Opener-Policy nor Cross-Origin-Resource-Policy was observed.',
      remediation: 'Add `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-site`.',
    });
  }

  // 4. Redacted Set-Cookie flag auditing (never store cookie value!)
  const cookieFlags: Array<{ name: string; flags: string[] }> = [];
  for (const rawCookie of setCookies) {
    const parts = rawCookie.split(';').map((p) => p.trim()).filter(Boolean);
    if (!parts.length) continue;
    const eqIdx = parts[0]!.indexOf('=');
    const name = (eqIdx > 0 ? parts[0]!.slice(0, eqIdx) : parts[0]!).trim().slice(0, 64);
    const attrs = parts.slice(1).map((a) => a.toLowerCase());
    const hasHttpOnly = attrs.includes('httponly');
    const hasSecure = attrs.includes('secure');
    const sameSite = attrs.find((a) => a.startsWith('samesite='));
    const domainAttr = attrs.find((a) => a.startsWith('domain='));
    cookieFlags.push({ name, flags: attrs.map((a) => a.split('=')[0]!) });

    if (SESSION_COOKIE_RE.test(name) && !hasHttpOnly) {
      score -= 15;
      findings.push({
        code: 'SL-CK-01',
        severity: 'HIGH',
        title: `Session cookie "${name}" missing HttpOnly`,
        detail: 'Client-side JavaScript can read this cookie via document.cookie during XSS.',
        remediation: `Set HttpOnly on cookie "${name}".`,
      });
    }
    if (!hasSecure) {
      score -= 15;
      findings.push({
        code: 'SL-CK-02',
        severity: 'HIGH',
        title: `Cookie "${name}" missing Secure flag`,
        detail: 'Cookie may be transmitted over plaintext HTTP connections.',
        remediation: `Add the Secure attribute to cookie "${name}".`,
      });
    }
    if (!sameSite || (sameSite === 'samesite=none' && !hasSecure)) {
      score -= 10;
      findings.push({
        code: 'SL-CK-03',
        severity: 'MEDIUM',
        title: `Cookie "${name}" missing or unsafe SameSite attribute`,
        detail: `Observed SameSite=${sameSite ?? 'unset'}; increases CSRF exposure.`,
        remediation: `Set SameSite=Lax or SameSite=Strict on cookie "${name}".`,
      });
    }
    if (domainAttr && domainAttr.includes('=.')) {
      score -= 5;
      findings.push({
        code: 'SL-CK-04',
        severity: 'MEDIUM',
        title: `Cookie "${name}" scoped broadly across subdomains`,
        detail: `Broad Domain attribute (${domainAttr}) lets any sibling subdomain read or overwrite the cookie.`,
        remediation: 'Omit Domain and prefer the `__Host-` prefix for session cookies.',
      });
    }
  }

  // 5. Passive transport & info-leak headers
  if (!redacted['strict-transport-security'] || (redacted['x-content-type-options'] ?? '').toLowerCase() !== 'nosniff') {
    score -= 10;
    findings.push({
      code: 'SL-HDR-01',
      severity: 'MEDIUM',
      title: 'Missing HSTS or X-Content-Type-Options: nosniff',
      detail: `HSTS=${redacted['strict-transport-security'] ? 'present' : 'missing'}, XCTO=${redacted['x-content-type-options'] ?? 'missing'}.`,
      remediation: 'Set `Strict-Transport-Security: max-age=31536000; includeSubDomains` and `X-Content-Type-Options: nosniff`.',
    });
  }

  const leaky = ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version']
    .filter((k) => Boolean(redacted[k]))
    .map((k) => `${k}: ${redacted[k]}`);
  if (redacted['server'] && /\d+\.\d+/.test(redacted['server'])) {
    leaky.push(`server: ${redacted['server']}`);
  }
  if (leaky.length > 0) {
    score -= 5;
    findings.push({
      code: 'SL-HDR-02',
      severity: 'LOW',
      title: 'Passive technology version disclosure in response headers',
      detail: `Disclosed header(s): ${leaky.join(', ')}.`,
      remediation: 'Strip version banners (X-Powered-By, Server version) at the reverse proxy/edge.',
    });
  }

  const finalScore = Math.max(0, Math.min(100, score));
  return {
    target,
    score: finalScore,
    grade: gradeFromScore(finalScore),
    redactedHeaders: redacted,
    cookieFlags,
    findings,
  };
}

/** Performs a single passive GET request (no redirect following, no active probing) against an in-scope public URL. */
export async function fetchPassiveHeaders(url: string): Promise<Record<string, string | string[]>> {
  const { url: safeUrl } = parsePublicInspectUrl(url);
  const res = await fetch(safeUrl, {
    method: 'GET',
    redirect: 'manual',
    headers: { 'user-agent': 'workers-lab-surface-lens/1.0 (authorized-passive-audit)' },
  });
  const out: Record<string, string | string[]> = {};
  res.headers.forEach((value, key) => {
    const k = key.toLowerCase();
    if (k === 'set-cookie') {
      const cur = out[k];
      if (Array.isArray(cur)) cur.push(value);
      else if (typeof cur === 'string') out[k] = [cur, value];
      else out[k] = [value];
    } else {
      out[k] = value;
    }
  });
  await res.body?.cancel();
  return out;
}

export function buildFindingReportMarkdown(
  target: string,
  score: number,
  grade: string,
  findings: Array<{ id?: number; code: string; severity: string; title: string; detail: string; remediation: string; status?: string }>,
): string {
  const safe = (s: string) => s.replace(/[`<>]/g, '');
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

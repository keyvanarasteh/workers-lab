import { isPublicTarget, normalizeUrl, sha256Hex, UserError } from '@workers-lab/engine';

export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type SpecKind = 'openapi' | 'swagger' | 'graphql-introspection' | 'graphql-sdl';
export type FindingStatus = 'open' | 'confirmed' | 'accepted' | 'false_positive';

export interface AuditFinding {
  ruleId: string;
  owasp: string;
  severity: Severity;
  endpoint: string;
  title: string;
  detail: string;
  remediation: string;
  fingerprint: string;
}

export interface EndpointSummary {
  key: string;
  authenticated: boolean;
  deprecated: boolean;
  sensitiveResponseFields: string[];
}

export interface SnapshotSummary {
  specKind: SpecKind;
  title: string;
  version: string;
  endpoints: EndpointSummary[];
  counts: Record<Severity, number>;
}

export interface AuditResult {
  specKind: SpecKind;
  specHash: string;
  summary: SnapshotSummary;
  findings: AuditFinding[];
}

export interface DriftDiff {
  addedEndpoints: string[];
  removedEndpoints: string[];
  addedUnauthenticated: string[];
  removedAuth: string[];
  newSensitiveFields: Array<{ endpoint: string; fields: string[] }>;
  hasCriticalDrift: boolean;
}

export interface ScopeCheck {
  ok: boolean;
  url?: string;
  host?: string;
  reason?: string;
}

export const MAX_SPEC_BYTES = 512 * 1024;
export const PASSIVE_FETCH_TIMEOUT_MS = 6_000;

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options']);
const MUTATING_METHODS = new Set(['post', 'put', 'patch', 'delete']);

const ADMIN_PATH_RE = /\/(admin|internal|debug|metrics|actuator|manage|root|superuser|system|export|backup|roles?|permissions?|impersonate|console|swagger|api-docs)\b/i;
const SENSITIVE_PATH_RE = /\/(users?|accounts?|orders?|invoices?|payments?|tokens?|keys?|secrets?|profile|billing|sessions?|credentials?|wallets?|tenants?)\b/i;
const BOLA_PARAM_RE = /\{(id|user_?id|account_?id|order_?id|invoice_?id|customer_?id|tenant_?id|org_?id|profile_?id|wallet_?id)\}/i;
const PAGINATION_PARAM_RE = /^(limit|per_?page|page_?size|page|cursor|offset|after|before|first|last|top|skip|max_?results)$/i;
const MASS_ASSIGN_FIELD_RE = /^(role|roles|is_?admin|admin|permissions?|scopes?|balance|credits?|verified|is_?verified|active|approved|owner_?id|tenant_?id|account_?type|plan|tier|password_?hash|salt|privilege|privileges)$/i;
const SENSITIVE_RESP_FIELD_RE = /^(password|passwd|password_?hash|secret|client_?secret|private_?key|api_?key|access_?token|refresh_?token|id_?token|session_?token|jwt|ssn|social_?security|credit_?card|card_?number|cvv|cvc|pin|totp_?secret|recovery_?codes?)$/i;
const GQL_ADMIN_MUTATION_RE = /(delete|remove|drop|grant|revoke|promote|setRole|updateRole|admin|impersonate|exportAll|resetAll|exec|runQuery|debug)/i;

const DOMAIN_RE = /^(\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const SPEC_NAME_RE = /^[a-z0-9][a-z0-9_-]{1,31}$/;

export function normalizeSpecName(raw: string): string {
  const s = raw.trim().toLowerCase();
  if (!SPEC_NAME_RE.test(s)) {
    throw new UserError('Spec name must be 2–32 chars of lowercase letters, digits, hyphens, or underscores.');
  }
  return s;
}

/** Validates and normalizes an authorized engagement scope pattern (domain or *.domain.tld). */
export function normalizeScopePattern(raw: string): string {
  let s = raw.trim().toLowerCase();
  if (!s) throw new UserError('Provide a domain or wildcard (e.g. api.example.com or *.example.com).');
  if (s.includes('://') || s.includes('/') || s.includes('@') || s.includes(':')) {
    throw new UserError('Scope must be a bare hostname or wildcard domain (no scheme, path, port, or credentials).');
  }
  if (!DOMAIN_RE.test(s)) {
    throw new UserError('Invalid domain format. Example: api.example.com or *.example.com.');
  }
  const probeHost = s.startsWith('*.') ? `probe.${s.slice(2)}` : s;
  if (!isPublicTarget(`https://${probeHost}/`)) {
    throw new UserError('Private, loopback, or local domains cannot be added to cloud scope.');
  }
  const labels = (s.startsWith('*.') ? s.slice(2) : s).split('.');
  if (labels.length < 2) {
    throw new UserError('Scope domain must include at least a second-level domain and TLD.');
  }
  return s;
}

/** Checks whether `host` matches at least one configured scope pattern (fail-closed on empty list). */
export function isHostInScope(host: string, scopes: readonly string[]): boolean {
  if (!scopes.length) return false;
  const h = host.trim().toLowerCase();
  for (const raw of scopes) {
    const p = raw.trim().toLowerCase();
    if (!p) continue;
    if (p.startsWith('*.')) {
      const base = p.slice(2);
      if (h === base || h.endsWith(`.${base}`)) return true;
    } else if (h === p) {
      return true;
    }
  }
  return false;
}

/** Scope-first, fail-closed URL gate: checks syntax, public target (anti-SSRF), and engagement allow-list. */
export function validateInScopeUrl(rawUrl: string, scopes: readonly string[]): ScopeCheck {
  const normalized = normalizeUrl(rawUrl);
  if (!normalized) {
    return { ok: false, reason: 'Invalid URL (only http/https without credentials allowed).' };
  }
  if (!isPublicTarget(normalized)) {
    return { ok: false, reason: 'Target is private, loopback, or internal (blocked by SSRF guard).' };
  }
  const host = new URL(normalized).hostname.toLowerCase();
  if (!scopes.length) {
    return { ok: false, host, reason: 'Scope allow-list is empty (fail-closed). Add an authorized domain with /scope_add first.' };
  }
  if (!isHostInScope(host, scopes)) {
    return { ok: false, host, reason: `Host "${host}" is outside the authorized scope allow-list.` };
  }
  return { ok: true, url: normalized, host };
}

/** Executes a single passive GET against an allow-listed spec URL (no redirects, 6s timeout, <=512 KB). */
export async function fetchPassiveSpec(rawUrl: string, scopes: readonly string[], fetchImpl: typeof fetch = fetch): Promise<{ url: string; host: string; text: string }> {
  const check = validateInScopeUrl(rawUrl, scopes);
  if (!check.ok || !check.url || !check.host) {
    throw new UserError(check.reason ?? 'Target refused by scope guard.');
  }

  const res = await fetchImpl(check.url, {
    method: 'GET',
    redirect: 'manual',
    headers: {
      accept: 'application/json, application/yaml, text/plain, */*;q=0.5',
      'user-agent': 'workers-lab-api-spec-auditor/1.0 (passive-authorized-audit)',
    },
    signal: AbortSignal.timeout(PASSIVE_FETCH_TIMEOUT_MS),
  });

  if (res.status >= 300 && res.status < 400) {
    throw new UserError(`Refused HTTP ${res.status} redirect (manual redirect policy — add final authorized URL directly).`);
  }
  if (!res.ok) {
    throw new UserError(`Spec fetch returned HTTP ${res.status}.`);
  }
  const lenHeader = Number(res.headers.get('content-length') ?? '0');
  if (Number.isFinite(lenHeader) && lenHeader > MAX_SPEC_BYTES) {
    throw new UserError(`Spec exceeds ${Math.round(MAX_SPEC_BYTES / 1024)} KB passive limit.`);
  }
  const text = await res.text();
  if (text.length > MAX_SPEC_BYTES) {
    throw new UserError(`Spec body exceeds ${Math.round(MAX_SPEC_BYTES / 1024)} KB passive limit.`);
  }
  return { url: check.url, host: check.host, text };
}

function stripFences(raw: string): string {
  const trimmed = raw.trim();
  const match = /^```(?:json|graphql|gql|yaml|yml)?\s*([\s\S]*?)```$/i.exec(trimmed);
  return match ? match[1]!.trim() : trimmed;
}

function makeFingerprint(ruleId: string, endpoint: string, tag: string): string {
  return `${ruleId}|${endpoint}|${tag}`.toLowerCase().slice(0, 180);
}

function resolveRef(root: Record<string, unknown>, schema: unknown, depth = 0): Record<string, unknown> | null {
  if (!schema || typeof schema !== 'object' || depth > 6) return null;
  const obj = schema as Record<string, unknown>;
  if (typeof obj.$ref === 'string' && obj.$ref.startsWith('#/')) {
    const parts = obj.$ref.slice(2).split('/').map((p) => p.replace(/~1/g, '/').replace(/~0/g, '~'));
    let cur: unknown = root;
    for (const part of parts) {
      if (cur && typeof cur === 'object' && part in (cur as Record<string, unknown>)) {
        cur = (cur as Record<string, unknown>)[part];
      } else {
        return null;
      }
    }
    return resolveRef(root, cur, depth + 1);
  }
  return obj;
}

function collectSchemaProperties(
  root: Record<string, unknown>,
  schema: unknown,
  depth = 0,
): Array<{ name: string; schema: Record<string, unknown> }> {
  const resolved = resolveRef(root, schema, depth);
  if (!resolved || depth > 5) return [];
  const out: Array<{ name: string; schema: Record<string, unknown> }> = [];
  if (resolved.properties && typeof resolved.properties === 'object') {
    for (const [k, v] of Object.entries(resolved.properties as Record<string, unknown>)) {
      const prop = resolveRef(root, v, depth + 1) ?? (typeof v === 'object' && v ? (v as Record<string, unknown>) : {});
      out.push({ name: k, schema: prop });
      if (prop.type === 'object' || prop.properties) {
        out.push(...collectSchemaProperties(root, prop, depth + 1));
      } else if (prop.type === 'array' && prop.items) {
        out.push(...collectSchemaProperties(root, prop.items, depth + 1));
      }
    }
  }
  for (const combiner of ['allOf', 'oneOf', 'anyOf']) {
    if (Array.isArray(resolved[combiner])) {
      for (const sub of resolved[combiner] as unknown[]) {
        out.push(...collectSchemaProperties(root, sub, depth + 1));
      }
    }
  }
  if (resolved.type === 'array' && resolved.items) {
    out.push(...collectSchemaProperties(root, resolved.items, depth + 1));
  }
  return out;
}

function isArrayResponse(root: Record<string, unknown>, schema: unknown): boolean {
  const resolved = resolveRef(root, schema);
  if (!resolved) return false;
  if (resolved.type === 'array') return true;
  if (resolved.properties && typeof resolved.properties === 'object') {
    const props = resolved.properties as Record<string, unknown>;
    for (const key of ['items', 'data', 'results', 'records', 'list']) {
      const sub = resolveRef(root, props[key]);
      if (sub?.type === 'array') return true;
    }
  }
  return false;
}

function auditOpenApi(doc: Record<string, unknown>, specHash: string): AuditResult {
  const isSwagger2 = typeof doc.swagger === 'string';
  const specKind: SpecKind = isSwagger2 ? 'swagger' : 'openapi';
  const info = (doc.info && typeof doc.info === 'object' ? doc.info : {}) as Record<string, unknown>;
  const title = typeof info.title === 'string' && info.title.trim() ? info.title.trim() : 'Untitled API';
  const version = typeof info.version === 'string' && info.version.trim() ? info.version.trim() : 'unknown';

  const findings: AuditFinding[] = [];
  const seenFp = new Set<string>();
  const addFinding = (f: Omit<AuditFinding, 'fingerprint'>, tag = '') => {
    const fingerprint = makeFingerprint(f.ruleId, f.endpoint, tag || f.title);
    if (seenFp.has(fingerprint)) return;
    seenFp.add(fingerprint);
    findings.push({ ...f, fingerprint });
  };

  // 1. Server / transport checks (API8)
  const servers = Array.isArray(doc.servers) ? (doc.servers as Array<Record<string, unknown>>) : [];
  for (const srv of servers) {
    const url = typeof srv?.url === 'string' ? srv.url.trim() : '';
    if (url.toLowerCase().startsWith('http://')) {
      addFinding({
        ruleId: 'API8-INSECURE-SERVER',
        owasp: 'API8:2023',
        severity: 'high',
        endpoint: `SERVER ${url}`,
        title: 'Plaintext HTTP server URL declared',
        detail: `Server "${url}" uses unencrypted HTTP instead of HTTPS.`,
        remediation: 'Enforce HTTPS (TLS 1.2+) and HSTS across all production API servers.',
      }, url);
    }
  }
  if (isSwagger2 && Array.isArray(doc.schemes) && (doc.schemes as unknown[]).includes('http')) {
    addFinding({
      ruleId: 'API8-INSECURE-SERVER',
      owasp: 'API8:2023',
      severity: 'high',
      endpoint: 'SWAGGER schemes',
      title: 'Plaintext HTTP scheme enabled',
      detail: 'Swagger 2.0 "schemes" includes unencrypted "http".',
      remediation: 'Restrict "schemes" to ["https"] only.',
    }, 'swagger-http');
  }

  // 2. Security scheme hygiene (API2)
  const components = (doc.components && typeof doc.components === 'object' ? doc.components : {}) as Record<string, unknown>;
  const secSchemes = (
    isSwagger2
      ? (doc.securityDefinitions && typeof doc.securityDefinitions === 'object' ? doc.securityDefinitions : {})
      : (components.securitySchemes && typeof components.securitySchemes === 'object' ? components.securitySchemes : {})
  ) as Record<string, Record<string, unknown>>;

  for (const [schemeName, scheme] of Object.entries(secSchemes)) {
    if (!scheme || typeof scheme !== 'object') continue;
    const type = String(scheme.type ?? '').toLowerCase();
    const httpScheme = String(scheme.scheme ?? '').toLowerCase();
    const loc = String(scheme.in ?? '').toLowerCase();
    if (type === 'basic' || (type === 'http' && httpScheme === 'basic')) {
      addFinding({
        ruleId: 'API2-WEAK-AUTH',
        owasp: 'API2:2023',
        severity: 'high',
        endpoint: `SCHEME ${schemeName}`,
        title: 'HTTP Basic authentication scheme declared',
        detail: `Security scheme "${schemeName}" uses static Basic credentials.`,
        remediation: 'Replace Basic Auth with short-lived OAuth2/OIDC bearer tokens or mTLS.',
      }, schemeName);
    }
    if (type === 'apikey' && loc === 'query') {
      addFinding({
        ruleId: 'API2-WEAK-AUTH',
        owasp: 'API2:2023',
        severity: 'high',
        endpoint: `SCHEME ${schemeName}`,
        title: 'API key passed in URL query string',
        detail: `Security scheme "${schemeName}" transmits credentials via query parameter ("in: query"), exposing them in proxy/browser logs.`,
        remediation: 'Pass API keys in Authorization/custom HTTP headers over TLS only.',
      }, `${schemeName}-query`);
    }
  }

  const globalSecurity = Array.isArray(doc.security) ? (doc.security as unknown[]) : [];
  const hasGlobalAuth = globalSecurity.some((s) => s && typeof s === 'object' && Object.keys(s as Record<string, unknown>).length > 0);

  // 3. Paths & operations
  const paths = (doc.paths && typeof doc.paths === 'object' ? doc.paths : {}) as Record<string, Record<string, unknown>>;
  const endpoints: EndpointSummary[] = [];
  const versionPrefixes = new Set<string>();

  for (const [pathStr, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== 'object') continue;
    const verMatch = /^\/(v\d+)\b/i.exec(pathStr);
    if (verMatch) versionPrefixes.add(verMatch[1]!.toLowerCase());

    const pathParams = Array.isArray(pathItem.parameters) ? (pathItem.parameters as Array<Record<string, unknown>>) : [];

    for (const [methodKey, opVal] of Object.entries(pathItem)) {
      const method = methodKey.toLowerCase();
      if (!HTTP_METHODS.has(method) || !opVal || typeof opVal !== 'object') continue;
      const op = opVal as Record<string, unknown>;
      const epKey = `${method.toUpperCase()} ${pathStr}`;

      const opHasOwnSecurity = Array.isArray(op.security);
      const effectiveSecurity = opHasOwnSecurity ? (op.security as unknown[]) : globalSecurity;
      const isAuthenticated = opHasOwnSecurity
        ? effectiveSecurity.some((s) => s && typeof s === 'object' && Object.keys(s as Record<string, unknown>).length > 0)
        : hasGlobalAuth;

      const isDeprecated = Boolean(op.deprecated);
      const isAdminPath = ADMIN_PATH_RE.test(pathStr);
      const isSensitivePath = SENSITIVE_PATH_RE.test(pathStr);
      const isMutating = MUTATING_METHODS.has(method);

      const allParams = [
        ...pathParams,
        ...(Array.isArray(op.parameters) ? (op.parameters as Array<Record<string, unknown>>) : []),
      ]
        .map((p) => resolveRef(doc, p) ?? p)
        .filter((p): p is Record<string, unknown> => Boolean(p && typeof p === 'object'));

      // API5: Admin / internal / debug endpoints without explicit auth or admin scope
      if (isAdminPath && !isAuthenticated) {
        addFinding({
          ruleId: 'API5-ADMIN-BFLA',
          owasp: 'API5:2023',
          severity: 'critical',
          endpoint: epKey,
          title: 'Privileged/admin endpoint lacks authentication',
          detail: `Administrative or internal route "${epKey}" has no security requirement.`,
          remediation: 'Enforce strict role/scope authorization (RBAC/ABAC) and restrict admin routes behind Zero Trust / Access.',
        });
      } else if (!isAuthenticated && (isMutating || isSensitivePath)) {
        // API2: Broken Auth — unauthenticated mutating or sensitive route
        const sev: Severity = isMutating ? 'critical' : 'high';
        addFinding({
          ruleId: 'API2-NO-AUTH',
          owasp: 'API2:2023',
          severity: sev,
          endpoint: epKey,
          title: isMutating ? 'Mutating endpoint missing authentication' : 'Sensitive read endpoint missing authentication',
          detail: opHasOwnSecurity
            ? `Operation "${epKey}" explicitly overrides global security with an empty requirement (security: []).`
            : `Operation "${epKey}" has no operation-level or global security scheme.`,
          remediation: 'Attach a strong authentication scheme (OAuth2/OIDC bearer) unless explicitly proven public by design.',
        });
      }

      // API1: BOLA / IDOR signal on object-ID path parameter
      if (BOLA_PARAM_RE.test(pathStr)) {
        const idParams = allParams.filter((p) => p.in === 'path' && BOLA_PARAM_RE.test(`{${String(p.name ?? '')}}`));
        const hasNumericId = idParams.some((p) => {
          const s = (resolveRef(doc, p.schema) ?? p) as Record<string, unknown>;
          return s.type === 'integer' || s.type === 'number';
        });
        if (!isAuthenticated || hasNumericId || isMutating) {
          addFinding({
            ruleId: 'API1-BOLA-PARAM',
            owasp: 'API1:2023',
            severity: !isAuthenticated ? 'critical' : hasNumericId ? 'high' : 'medium',
            endpoint: epKey,
            title: hasNumericId ? 'Sequential/numeric object ID in route (BOLA risk)' : 'Object-level ID route requires ownership verification',
            detail: `Route "${epKey}" exposes a direct object identifier${hasNumericId ? ' with integer/numeric schema' : ''}.`,
            remediation: 'Enforce object-level ownership checks server-side on every request and prefer non-enumerable UUIDs.',
          });
        }
      }

      // API3 (Request): Mass assignment / writable privileged fields
      const reqSchemas: unknown[] = [];
      if (op.requestBody && typeof op.requestBody === 'object') {
        const rb = resolveRef(doc, op.requestBody) ?? (op.requestBody as Record<string, unknown>);
        const content = (rb.content && typeof rb.content === 'object' ? rb.content : {}) as Record<string, Record<string, unknown>>;
        for (const media of Object.values(content)) {
          if (media?.schema) reqSchemas.push(media.schema);
        }
      }
      for (const p of allParams) {
        if (p.in === 'body' && p.schema) reqSchemas.push(p.schema);
      }

      const massAssignFields = new Set<string>();
      let unboundedInputCount = 0;
      for (const rs of reqSchemas) {
        for (const prop of collectSchemaProperties(doc, rs)) {
          if (MASS_ASSIGN_FIELD_RE.test(prop.name) && prop.schema.readOnly !== true) {
            massAssignFields.add(prop.name);
          }
          if (
            (prop.schema.type === 'string' && prop.schema.maxLength === undefined && !Array.isArray(prop.schema.enum)) ||
            (prop.schema.type === 'array' && prop.schema.maxItems === undefined)
          ) {
            unboundedInputCount += 1;
          }
        }
      }
      if (massAssignFields.size > 0) {
        const list = [...massAssignFields].sort();
        addFinding({
          ruleId: 'API3-MASS-ASSIGN',
          owasp: 'API3:2023',
          severity: 'high',
          endpoint: epKey,
          title: 'Privileged writable fields in request body (Mass Assignment)',
          detail: `Writable fields [${list.join(', ')}] appear in request schema without readOnly: true.`,
          remediation: 'Remove privileged attributes from client-writable DTOs or enforce strict allow-listed field binding.',
        }, list.join(','));
      }
      if (unboundedInputCount >= 2 && isMutating) {
        addFinding({
          ruleId: 'API4-UNBOUNDED-INPUT',
          owasp: 'API4:2023',
          severity: 'low',
          endpoint: epKey,
          title: 'Unbounded string/array request inputs',
          detail: `${unboundedInputCount} request fields lack maxLength/maxItems constraints.`,
          remediation: 'Define explicit maxLength, maxItems, and payload size caps at schema and edge gateway layers.',
        });
      }

      // API3 (Response): Excessive data exposure & API4: Missing pagination on collection GET
      const sensitiveResp = new Set<string>();
      let returnsCollection = false;
      const responses = (op.responses && typeof op.responses === 'object' ? op.responses : {}) as Record<string, unknown>;
      for (const [code, respRaw] of Object.entries(responses)) {
        if (!/^2\d\d$/.test(code)) continue;
        const resp = resolveRef(doc, respRaw);
        if (!resp) continue;
        const respSchemas: unknown[] = [];
        if (resp.schema) respSchemas.push(resp.schema);
        if (resp.content && typeof resp.content === 'object') {
          for (const media of Object.values(resp.content as Record<string, Record<string, unknown>>)) {
            if (media?.schema) respSchemas.push(media.schema);
          }
        }
        for (const rs of respSchemas) {
          if (isArrayResponse(doc, rs)) returnsCollection = true;
          for (const prop of collectSchemaProperties(doc, rs)) {
            if (SENSITIVE_RESP_FIELD_RE.test(prop.name)) {
              sensitiveResp.add(prop.name);
            }
          }
        }
      }

      const sensitiveList = [...sensitiveResp].sort();
      if (sensitiveList.length > 0) {
        addFinding({
          ruleId: 'API3-EXCESSIVE-DATA',
          owasp: 'API3:2023',
          severity: 'high',
          endpoint: epKey,
          title: 'Sensitive fields exposed in response schema',
          detail: `2xx response schema includes sensitive properties: [${sensitiveList.join(', ')}].`,
          remediation: 'Strip secrets, password hashes, and unnecessary PII from API response DTOs.',
        }, sensitiveList.join(','));
      }

      if (method === 'get' && returnsCollection) {
        const hasPagination = allParams.some((p) => p.in === 'query' && PAGINATION_PARAM_RE.test(String(p.name ?? '')));
        if (!hasPagination) {
          addFinding({
            ruleId: 'API4-NO-PAGINATION',
            owasp: 'API4:2023',
            severity: 'medium',
            endpoint: epKey,
            title: 'Collection endpoint lacks pagination bounds',
            detail: `GET "${pathStr}" returns a list/array without a limit/page/cursor query parameter.`,
            remediation: 'Require bounded pagination (e.g., limit <= 100 + cursor) to prevent resource exhaustion.',
          });
        }
      }

      // API9: Deprecated endpoint still live in spec
      if (isDeprecated) {
        addFinding({
          ruleId: 'API9-DEPRECATED-ACTIVE',
          owasp: 'API9:2023',
          severity: 'medium',
          endpoint: epKey,
          title: 'Deprecated endpoint still present in active spec',
          detail: `"${epKey}" is marked deprecated: true and increases shadow/zombie API surface.`,
          remediation: 'Set a sunset schedule and retire deprecated endpoints from gateways and specs.',
        });
      }

      endpoints.push({
        key: epKey,
        authenticated: isAuthenticated,
        deprecated: isDeprecated,
        sensitiveResponseFields: sensitiveList,
      });
    }
  }

  // API9: Multiple API versions coexisting
  if (versionPrefixes.size > 1) {
    const versions = [...versionPrefixes].sort();
    addFinding({
      ruleId: 'API9-LEGACY-VERSION',
      owasp: 'API9:2023',
      severity: 'low',
      endpoint: `SPEC ${versions.join(', ')}`,
      title: 'Multiple API major versions coexist in one specification',
      detail: `Spec exposes multiple version prefixes (${versions.join(', ')}), risking inconsistent security controls.`,
      remediation: 'Inventory legacy versions, verify parity of auth/rate-limits, and deprecate older versions.',
    }, versions.join(','));
  }

  return finalizeAudit(specKind, specHash, title, version, endpoints, findings);
}

function auditGraphqlIntrospection(schemaObj: Record<string, unknown>, specHash: string): AuditResult {
  const findings: AuditFinding[] = [];
  const endpoints: EndpointSummary[] = [];
  const seenFp = new Set<string>();
  const addFinding = (f: Omit<AuditFinding, 'fingerprint'>, tag = '') => {
    const fingerprint = makeFingerprint(f.ruleId, f.endpoint, tag || f.title);
    if (seenFp.has(fingerprint)) return;
    seenFp.add(fingerprint);
    findings.push({ ...f, fingerprint });
  };

  addFinding({
    ruleId: 'API8-GQL-INTROSPECTION',
    owasp: 'API8:2023',
    severity: 'medium',
    endpoint: 'GRAPHQL __schema',
    title: 'GraphQL Introspection schema exposed',
    detail: 'A full GraphQL introspection payload (__schema) was supplied — verify introspection is disabled in production.',
    remediation: 'Disable GraphQL introspection in production environments and restrict schema docs to authorized networks.',
  });

  const types = Array.isArray(schemaObj.types) ? (schemaObj.types as Array<Record<string, unknown>>) : [];
  const queryTypeName = (schemaObj.queryType as Record<string, unknown> | undefined)?.name ?? 'Query';
  const mutationTypeName = (schemaObj.mutationType as Record<string, unknown> | undefined)?.name ?? 'Mutation';

  const typeMap = new Map<string, Record<string, unknown>>();
  for (const t of types) {
    if (typeof t?.name === 'string' && !t.name.startsWith('__')) {
      typeMap.set(t.name, t);
    }
  }

  const unwrapTypeName = (t: unknown): { name: string; isList: boolean } => {
    let cur = t as Record<string, unknown> | undefined;
    let isList = false;
    for (let i = 0; i < 6 && cur; i++) {
      if (cur.kind === 'LIST') isList = true;
      if (typeof cur.name === 'string') return { name: cur.name, isList };
      cur = cur.ofType as Record<string, unknown> | undefined;
    }
    return { name: 'Unknown', isList };
  };

  for (const [rootName, kindLabel] of [[String(queryTypeName), 'Query'], [String(mutationTypeName), 'Mutation']] as const) {
    const rootType = typeMap.get(rootName);
    if (!rootType || !Array.isArray(rootType.fields)) continue;
    for (const field of rootType.fields as Array<Record<string, unknown>>) {
      const fName = String(field.name ?? '');
      if (!fName) continue;
      const epKey = `GQL ${kindLabel}.${fName}`;
      const args = Array.isArray(field.args) ? (field.args as Array<Record<string, unknown>>) : [];
      const ret = unwrapTypeName(field.type);
      const retType = typeMap.get(ret.name);
      const sensitiveResp: string[] = [];
      if (retType && Array.isArray(retType.fields)) {
        for (const rf of retType.fields as Array<Record<string, unknown>>) {
          const rfn = String(rf.name ?? '');
          if (SENSITIVE_RESP_FIELD_RE.test(rfn)) sensitiveResp.push(rfn);
        }
      }
      sensitiveResp.sort();

      if (kindLabel === 'Mutation' && GQL_ADMIN_MUTATION_RE.test(fName)) {
        addFinding({
          ruleId: 'API5-ADMIN-BFLA',
          owasp: 'API5:2023',
          severity: 'critical',
          endpoint: epKey,
          title: 'Privileged GraphQL mutation requires function-level auth check',
          detail: `Mutation "${fName}" performs administrative/destructive action and introspection exposes no auth guarantee.`,
          remediation: 'Enforce directive/resolver-level RBAC on every privileged GraphQL mutation.',
        });
      }
      if (kindLabel === 'Query' && ret.isList && !args.some((a) => PAGINATION_PARAM_RE.test(String(a.name ?? '')))) {
        addFinding({
          ruleId: 'API4-NO-PAGINATION',
          owasp: 'API4:2023',
          severity: 'medium',
          endpoint: epKey,
          title: 'Unbounded GraphQL list query without pagination args',
          detail: `Query "${fName}" returns [${ret.name}] without limit/first/cursor arguments.`,
          remediation: 'Enforce Relay cursor pagination, max page size, and query depth/cost limits.',
        });
      }
      if (sensitiveResp.length > 0) {
        addFinding({
          ruleId: 'API3-EXCESSIVE-DATA',
          owasp: 'API3:2023',
          severity: 'high',
          endpoint: epKey,
          title: 'GraphQL return type exposes sensitive fields',
          detail: `Type "${ret.name}" contains sensitive fields: [${sensitiveResp.join(', ')}].`,
          remediation: 'Remove sensitive fields from GraphQL object types or guard them with strict field-level authorization.',
        }, sensitiveResp.join(','));
      }
      for (const arg of args) {
        const argType = typeMap.get(unwrapTypeName(arg.type).name);
        if (argType && Array.isArray(argType.inputFields)) {
          const badInputs = (argType.inputFields as Array<Record<string, unknown>>)
            .map((f) => String(f.name ?? ''))
            .filter((n) => MASS_ASSIGN_FIELD_RE.test(n));
          if (badInputs.length > 0) {
            addFinding({
              ruleId: 'API3-MASS-ASSIGN',
              owasp: 'API3:2023',
              severity: 'high',
              endpoint: epKey,
              title: 'Privileged fields accepted in GraphQL input object',
              detail: `Input "${String(argType.name)}" accepts [${badInputs.sort().join(', ')}].`,
              remediation: 'Separate admin-only input types from user-facing mutation inputs.',
            }, badInputs.sort().join(','));
          }
        }
      }
      if (field.isDeprecated) {
        addFinding({
          ruleId: 'API9-DEPRECATED-ACTIVE',
          owasp: 'API9:2023',
          severity: 'medium',
          endpoint: epKey,
          title: 'Deprecated GraphQL field still active',
          detail: `"${epKey}" is marked deprecated in the schema.`,
          remediation: 'Remove deprecated fields after client migration.',
        });
      }

      endpoints.push({
        key: epKey,
        authenticated: false,
        deprecated: Boolean(field.isDeprecated),
        sensitiveResponseFields: sensitiveResp,
      });
    }
  }

  return finalizeAudit('graphql-introspection', specHash, 'GraphQL Introspection', 'introspection', endpoints, findings);
}

function auditGraphqlSdl(sdl: string, specHash: string): AuditResult {
  const findings: AuditFinding[] = [];
  const endpoints: EndpointSummary[] = [];
  const seenFp = new Set<string>();
  const addFinding = (f: Omit<AuditFinding, 'fingerprint'>, tag = '') => {
    const fingerprint = makeFingerprint(f.ruleId, f.endpoint, tag || f.title);
    if (seenFp.has(fingerprint)) return;
    seenFp.add(fingerprint);
    findings.push({ ...f, fingerprint });
  };

  const blockRe = /\b(type|input)\s+([A-Za-z_][A-Za-z0-9_]*)[^{]*\{([^}]*)\}/g;
  const typeFields = new Map<string, string[]>();
  const inputFields = new Map<string, string[]>();

  let m: RegExpExecArray | null;
  while ((m = blockRe.exec(sdl)) !== null) {
    const kind = m[1]!;
    const name = m[2]!;
    const body = m[3]!;
    const lines = body
      .split(/\r?\n/)
      .map((l) => l.replace(/#.*$/, '').trim())
      .filter(Boolean);
    if (kind === 'input') {
      inputFields.set(name, lines);
    } else {
      typeFields.set(name, lines);
    }
  }

  // Check input types for mass assignment
  for (const [inputName, lines] of inputFields.entries()) {
    const joined = lines.join('\n');
    const bad: string[] = [];
    for (const fm of joined.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*:/g)) {
      if (MASS_ASSIGN_FIELD_RE.test(fm[1]!)) bad.push(fm[1]!);
    }
    if (bad.length > 0) {
      const uniq = [...new Set(bad)].sort();
      addFinding({
        ruleId: 'API3-MASS-ASSIGN',
        owasp: 'API3:2023',
        severity: 'high',
        endpoint: `GQL input.${inputName}`,
        title: 'Privileged fields in GraphQL input type',
        detail: `Input "${inputName}" allows client-supplied [${uniq.join(', ')}].`,
        remediation: 'Separate privileged administrative inputs from public mutation schemas.',
      }, uniq.join(','));
    }
  }

  // Check object types for sensitive exposed fields
  const sensitiveByType = new Map<string, string[]>();
  for (const [typeName, lines] of typeFields.entries()) {
    if (typeName === 'Query' || typeName === 'Mutation' || typeName === 'Subscription') continue;
    const joined = lines.join('\n');
    const sensSet = new Set<string>();
    for (const fm of joined.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*:/g)) {
      if (SENSITIVE_RESP_FIELD_RE.test(fm[1]!)) sensSet.add(fm[1]!);
    }
    if (sensSet.size > 0) sensitiveByType.set(typeName, [...sensSet].sort());
  }

  for (const rootKind of ['Query', 'Mutation'] as const) {
    const lines = typeFields.get(rootKind) ?? [];
    for (const line of lines) {
      const fm = /^([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:\s*([^\s@]+)(.*)$/.exec(line);
      if (!fm) continue;
      const fieldName = fm[1]!;
      const argStr = fm[2] ?? '';
      const returnSpec = fm[3]!;
      const directives = fm[4] ?? '';
      const epKey = `GQL ${rootKind}.${fieldName}`;
      const hasAuthDir = /@(auth|requireAuth|hasRole|authenticated|admin|scope|guard)\b/i.test(directives);
      const isDeprecated = /@deprecated\b/i.test(directives);
      const isList = returnSpec.startsWith('[');
      const retTypeName = returnSpec.replace(/[[\]!]/g, '');
      const sensResp = sensitiveByType.get(retTypeName) ?? [];

      if (rootKind === 'Mutation' && !hasAuthDir) {
        const isAdminMut = GQL_ADMIN_MUTATION_RE.test(fieldName);
        addFinding({
          ruleId: isAdminMut ? 'API5-ADMIN-BFLA' : 'API2-NO-AUTH',
          owasp: isAdminMut ? 'API5:2023' : 'API2:2023',
          severity: isAdminMut ? 'critical' : 'high',
          endpoint: epKey,
          title: isAdminMut ? 'Privileged GraphQL mutation missing auth directive' : 'GraphQL mutation missing explicit auth directive',
          detail: `"${epKey}" has no @auth/@hasRole directive in SDL.`,
          remediation: 'Apply explicit authentication and role-based authorization directives/guards.',
        });
      }
      if (rootKind === 'Query' && isList) {
        const argNames = argStr.split(',').map((a) => a.split(':')[0]?.trim() ?? '');
        if (!argNames.some((n) => PAGINATION_PARAM_RE.test(n))) {
          addFinding({
            ruleId: 'API4-NO-PAGINATION',
            owasp: 'API4:2023',
            severity: 'medium',
            endpoint: epKey,
            title: 'Unbounded GraphQL list query without pagination',
            detail: `"${epKey}" returns "${returnSpec}" without limit/first/cursor parameters.`,
            remediation: 'Add cursor/limit pagination and enforce query complexity/depth ceilings.',
          });
        }
      }
      if (sensResp.length > 0) {
        addFinding({
          ruleId: 'API3-EXCESSIVE-DATA',
          owasp: 'API3:2023',
          severity: 'high',
          endpoint: epKey,
          title: 'GraphQL return type exposes sensitive fields',
          detail: `Return type "${retTypeName}" exposes [${sensResp.join(', ')}].`,
          remediation: 'Remove secret/PII fields from GraphQL types or restrict with field-level authorization.',
        }, sensResp.join(','));
      }
      if (isDeprecated) {
        addFinding({
          ruleId: 'API9-DEPRECATED-ACTIVE',
          owasp: 'API9:2023',
          severity: 'medium',
          endpoint: epKey,
          title: 'Deprecated GraphQL field still present',
          detail: `"${epKey}" carries @deprecated.`,
          remediation: 'Retire deprecated GraphQL fields once clients migrate.',
        });
      }

      endpoints.push({
        key: epKey,
        authenticated: hasAuthDir,
        deprecated: isDeprecated,
        sensitiveResponseFields: sensResp,
      });
    }
  }

  if (endpoints.length === 0 && inputFields.size === 0) {
    throw new UserError('Could not find OpenAPI paths or GraphQL Query/Mutation definitions in the supplied spec.');
  }

  return finalizeAudit('graphql-sdl', specHash, 'GraphQL SDL', 'sdl', endpoints, findings);
}

function finalizeAudit(
  specKind: SpecKind,
  specHash: string,
  title: string,
  version: string,
  endpoints: EndpointSummary[],
  findings: AuditFinding[],
): AuditResult {
  findings.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.endpoint.localeCompare(b.endpoint));
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] += 1;
  endpoints.sort((a, b) => a.key.localeCompare(b.key));
  return {
    specKind,
    specHash,
    summary: { specKind, title, version, endpoints, counts },
    findings,
  };
}

/** Auto-detects OpenAPI 3.x, Swagger 2.0, GraphQL Introspection JSON, or GraphQL SDL and audits passively. */
export async function auditSpecText(rawInput: string): Promise<AuditResult> {
  const text = stripFences(rawInput);
  if (!text) throw new UserError('Spec input is empty.');
  if (text.length > MAX_SPEC_BYTES) {
    throw new UserError(`Spec exceeds ${Math.round(MAX_SPEC_BYTES / 1024)} KB limit.`);
  }
  const specHash = await sha256Hex(text);

  if (text.startsWith('{')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new UserError('Invalid JSON specification. Check syntax or paste valid OpenAPI JSON / GraphQL SDL.');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new UserError('JSON specification root must be an object.');
    }
    const obj = parsed as Record<string, unknown>;
    if (typeof obj.openapi === 'string' || typeof obj.swagger === 'string' || (obj.paths && typeof obj.paths === 'object')) {
      return auditOpenApi(obj, specHash);
    }
    const gqlSchema = (
      obj.__schema && typeof obj.__schema === 'object'
        ? obj.__schema
        : (obj.data && typeof obj.data === 'object' && (obj.data as Record<string, unknown>).__schema)
    ) as Record<string, unknown> | undefined;
    if (gqlSchema && typeof gqlSchema === 'object') {
      return auditGraphqlIntrospection(gqlSchema, specHash);
    }
    throw new UserError('Unrecognized JSON schema: expected OpenAPI 3.x ("openapi"), Swagger 2.0 ("swagger"), or GraphQL introspection ("__schema").');
  }

  if (/\b(type|input)\s+[A-Za-z_][A-Za-z0-9_]*[^{]*\{/.test(text)) {
    return auditGraphqlSdl(text, specHash);
  }

  throw new UserError('Unrecognized specification format. Paste OpenAPI/Swagger JSON, GraphQL Introspection JSON, or GraphQL SDL.');
}

/** Compares two consecutive snapshots to surface newly exposed endpoints, auth regressions, and sensitive field leaks. */
export function diffSnapshots(prev: SnapshotSummary, next: SnapshotSummary): DriftDiff {
  const prevMap = new Map(prev.endpoints.map((e) => [e.key, e]));
  const nextMap = new Map(next.endpoints.map((e) => [e.key, e]));

  const addedEndpoints: string[] = [];
  const addedUnauthenticated: string[] = [];
  const removedAuth: string[] = [];
  const newSensitiveFields: Array<{ endpoint: string; fields: string[] }> = [];

  for (const [key, ep] of nextMap.entries()) {
    const before = prevMap.get(key);
    if (!before) {
      addedEndpoints.push(key);
      if (!ep.authenticated) addedUnauthenticated.push(key);
      if (ep.sensitiveResponseFields.length > 0) {
        newSensitiveFields.push({ endpoint: key, fields: ep.sensitiveResponseFields });
      }
    } else {
      if (before.authenticated && !ep.authenticated) removedAuth.push(key);
      const oldSet = new Set(before.sensitiveResponseFields);
      const addedSens = ep.sensitiveResponseFields.filter((f) => !oldSet.has(f));
      if (addedSens.length > 0) newSensitiveFields.push({ endpoint: key, fields: addedSens });
    }
  }

  const removedEndpoints = [...prevMap.keys()].filter((k) => !nextMap.has(k));

  return {
    addedEndpoints: addedEndpoints.sort(),
    removedEndpoints: removedEndpoints.sort(),
    addedUnauthenticated: addedUnauthenticated.sort(),
    removedAuth: removedAuth.sort(),
    newSensitiveFields,
    hasCriticalDrift: addedUnauthenticated.length > 0 || removedAuth.length > 0 || newSensitiveFields.length > 0,
  };
}

/** Generates a sanitized Markdown pentest report (zero tokens/secrets). */
export function renderMarkdownReport(
  specName: string,
  specHash: string,
  summary: SnapshotSummary,
  findings: ReadonlyArray<{ ruleId: string; owasp: string; severity: string; endpoint: string; title: string; status: string; remediation: string }>,
): string {
  const safe = (s: string) => s.replace(/[\r\n|]+/g, ' ').trim();
  const lines = [
    `# Passive API Security Audit Report — ${safe(specName)}`,
    '',
    `- **Specification:** ${safe(summary.title)} (${safe(summary.version)}, \`${summary.specKind}\`)`,
    `- **SHA-256 Digest:** \`${specHash}\``,
    `- **Endpoints Inventoried:** ${summary.endpoints.length}`,
    `- **Severity Breakdown:** Critical: ${summary.counts.critical} | High: ${summary.counts.high} | Medium: ${summary.counts.medium} | Low: ${summary.counts.low}`,
    '- **Methodology:** 100% passive OpenAPI/GraphQL specification audit against OWASP API Security Top 10 (2023). Zero active scanning or exploitation performed.',
    '',
    '## Findings',
    '',
  ];
  if (!findings.length) {
    lines.push('_No passive OWASP API Top 10 findings detected._');
  } else {
    lines.push('| Severity | OWASP | Rule | Endpoint | Status | Finding | Remediation |');
    lines.push('|---|---|---|---|---|---|---|');
    for (const f of findings) {
      lines.push(
        `| ${safe(f.severity.toUpperCase())} | ${safe(f.owasp)} | \`${safe(f.ruleId)}\` | \`${safe(f.endpoint)}\` | ${safe(f.status)} | ${safe(f.title)} | ${safe(f.remediation)} |`,
      );
    }
  }
  return lines.join('\n');
}

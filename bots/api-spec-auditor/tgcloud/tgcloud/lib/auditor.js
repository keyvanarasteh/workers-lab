import { fetch } from 'sdk';
import { sha256Hex } from './sha256.js';
import { UserError } from './engine/validate.js';

export const MAX_SPEC_BYTES = 512 * 1024;

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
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
const URL_RE = /^(https?):\/\/([^/?#@]+)(?:[/?#].*)?$/i;

export function normalizeSpecName(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  if (!SPEC_NAME_RE.test(s)) {
    throw new UserError('Spec name must be 2–32 chars of lowercase letters, digits, hyphens, or underscores.');
  }
  return s;
}

function isPrivateIpv4(host) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return false;
  const o = m.slice(1).map(Number);
  if (o.some((n) => n < 0 || n > 255)) return true;
  if (o[0] === 0 || o[0] === 10 || o[0] === 127) return true;
  if (o[0] === 169 && o[1] === 254) return true;
  if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return true;
  if (o[0] === 192 && o[1] === 168) return true;
  if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return true;
  if (o[0] >= 224) return true;
  return false;
}

/** Pure-JS SSRF guard (no URL class in Telegram Serverless). */
export function isPublicHost(rawHost) {
  const host = String(rawHost ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return false;
  if (host === 'localhost' || host === '::1' || host === '::' || /\.(localhost|local|internal|lan|home|corp)$/.test(host)) {
    return false;
  }
  if (host.includes(':')) {
    if (/^(fe80|fc|fd|ff|::ffff:127\.|::ffff:10\.|::ffff:192\.168\.|::ffff:169\.254\.)/i.test(host)) return false;
    return false; // Refuse raw IPv6 literals for cloud spec fetches
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return !isPrivateIpv4(host);
  return host.includes('.');
}

export function extractHost(rawUrl) {
  const s = String(rawUrl ?? '').trim();
  const m = URL_RE.exec(s);
  if (!m) return null;
  const authority = m[2];
  if (authority.includes('@')) return null;
  if (authority.startsWith('[')) {
    const end = authority.indexOf(']');
    return end === -1 ? null : authority.slice(1, end).toLowerCase();
  }
  return authority.split(':')[0].toLowerCase();
}

export function normalizeScopePattern(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  if (!s) throw new UserError('Provide a domain or wildcard (e.g. api.example.com or *.example.com).');
  if (s.includes('://') || s.includes('/') || s.includes('@') || s.includes(':')) {
    throw new UserError('Scope must be a bare hostname or wildcard domain.');
  }
  if (!DOMAIN_RE.test(s)) throw new UserError('Invalid domain format. Example: api.example.com or *.example.com.');
  const probe = s.startsWith('*.') ? `probe.${s.slice(2)}` : s;
  if (!isPublicHost(probe)) throw new UserError('Private, loopback, or local domains cannot be added to cloud scope.');
  return s;
}

export function isHostInScope(host, scopes) {
  if (!Array.isArray(scopes) || !scopes.length) return false;
  const h = String(host ?? '').trim().toLowerCase();
  for (const raw of scopes) {
    const p = String(raw ?? '').trim().toLowerCase();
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

/** Fail-closed URL validation: syntax + anti-SSRF + engagement allow-list. */
export function validateInScopeUrl(rawUrl, scopes) {
  const s = String(rawUrl ?? '').trim();
  const host = extractHost(s);
  if (!host) return { ok: false, reason: 'Invalid URL (only http/https without credentials allowed).' };
  if (!isPublicHost(host)) return { ok: false, host, reason: 'Target is private, loopback, or internal (blocked by SSRF guard).' };
  if (!Array.isArray(scopes) || !scopes.length) {
    return { ok: false, host, reason: 'Scope allow-list is empty (fail-closed). Add an authorized domain with /scope_add first.' };
  }
  if (!isHostInScope(host, scopes)) {
    return { ok: false, host, reason: `Host "${host}" is outside the authorized scope allow-list.` };
  }
  return { ok: true, url: s, host };
}

/** Single passive GET against an allow-listed spec URL (no redirects, bounded size). */
export async function fetchPassiveSpec(rawUrl, scopes) {
  const check = validateInScopeUrl(rawUrl, scopes);
  if (!check.ok) throw new UserError(check.reason ?? 'Target refused by scope guard.');

  const res = await fetch(check.url, {
    method: 'GET',
    redirect: 'manual',
    headers: { accept: 'application/json, text/plain, */*;q=0.5' },
  });
  if (res.status >= 300 && res.status < 400) {
    throw new UserError(`Refused HTTP ${res.status} redirect (manual redirect policy).`);
  }
  if (!res.ok) throw new UserError(`Spec fetch returned HTTP ${res.status}.`);
  const text = typeof res.text === 'function' ? await res.text() : JSON.stringify(await res.json());
  if (text.length > MAX_SPEC_BYTES) {
    throw new UserError(`Spec body exceeds ${Math.round(MAX_SPEC_BYTES / 1024)} KB passive limit.`);
  }
  return { url: check.url, host: check.host, text };
}

function stripFences(raw) {
  const trimmed = String(raw ?? '').trim();
  const m = /^```(?:json|graphql|gql|yaml|yml)?\s*([\s\S]*?)```$/i.exec(trimmed);
  return m ? m[1].trim() : trimmed;
}

function makeFingerprint(ruleId, endpoint, tag) {
  return `${ruleId}|${endpoint}|${tag}`.toLowerCase().slice(0, 180);
}

function resolveRef(root, schema, depth = 0) {
  if (!schema || typeof schema !== 'object' || depth > 6) return null;
  if (typeof schema.$ref === 'string' && schema.$ref.startsWith('#/')) {
    const parts = schema.$ref.slice(2).split('/').map((p) => p.replace(/~1/g, '/').replace(/~0/g, '~'));
    let cur = root;
    for (const part of parts) {
      if (cur && typeof cur === 'object' && Object.hasOwn(cur, part)) cur = cur[part];
      else return null;
    }
    return resolveRef(root, cur, depth + 1);
  }
  return schema;
}

function collectSchemaProperties(root, schema, depth = 0) {
  const resolved = resolveRef(root, schema, depth);
  if (!resolved || depth > 5) return [];
  const out = [];
  if (resolved.properties && typeof resolved.properties === 'object') {
    for (const [k, v] of Object.entries(resolved.properties)) {
      const prop = resolveRef(root, v, depth + 1) ?? (typeof v === 'object' && v ? v : {});
      out.push({ name: k, schema: prop });
      if (prop.type === 'object' || prop.properties) out.push(...collectSchemaProperties(root, prop, depth + 1));
      else if (prop.type === 'array' && prop.items) out.push(...collectSchemaProperties(root, prop.items, depth + 1));
    }
  }
  for (const combiner of ['allOf', 'oneOf', 'anyOf']) {
    if (Array.isArray(resolved[combiner])) {
      for (const sub of resolved[combiner]) out.push(...collectSchemaProperties(root, sub, depth + 1));
    }
  }
  if (resolved.type === 'array' && resolved.items) out.push(...collectSchemaProperties(root, resolved.items, depth + 1));
  return out;
}

function isArrayResponse(root, schema) {
  const resolved = resolveRef(root, schema);
  if (!resolved) return false;
  if (resolved.type === 'array') return true;
  if (resolved.properties && typeof resolved.properties === 'object') {
    for (const key of ['items', 'data', 'results', 'records', 'list']) {
      const sub = resolveRef(root, resolved.properties[key]);
      if (sub?.type === 'array') return true;
    }
  }
  return false;
}

function finalizeAudit(specKind, specHash, title, version, endpoints, findings) {
  findings.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.endpoint.localeCompare(b.endpoint));
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] += 1;
  endpoints.sort((a, b) => a.key.localeCompare(b.key));
  return { specKind, specHash, summary: { specKind, title, version, endpoints, counts }, findings };
}

function auditOpenApi(doc, specHash) {
  const isSwagger2 = typeof doc.swagger === 'string';
  const specKind = isSwagger2 ? 'swagger' : 'openapi';
  const info = doc.info && typeof doc.info === 'object' ? doc.info : {};
  const title = typeof info.title === 'string' && info.title.trim() ? info.title.trim() : 'Untitled API';
  const version = typeof info.version === 'string' && info.version.trim() ? info.version.trim() : 'unknown';

  const findings = [];
  const seenFp = new Set();
  const addFinding = (f, tag = '') => {
    const fingerprint = makeFingerprint(f.ruleId, f.endpoint, tag || f.title);
    if (seenFp.has(fingerprint)) return;
    seenFp.add(fingerprint);
    findings.push({ ...f, fingerprint });
  };

  const servers = Array.isArray(doc.servers) ? doc.servers : [];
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
  if (isSwagger2 && Array.isArray(doc.schemes) && doc.schemes.includes('http')) {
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

  const components = doc.components && typeof doc.components === 'object' ? doc.components : {};
  const secSchemes = isSwagger2
    ? (doc.securityDefinitions && typeof doc.securityDefinitions === 'object' ? doc.securityDefinitions : {})
    : (components.securitySchemes && typeof components.securitySchemes === 'object' ? components.securitySchemes : {});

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
        detail: `Security scheme "${schemeName}" transmits credentials via query parameter ("in: query").`,
        remediation: 'Pass API keys in Authorization/custom HTTP headers over TLS only.',
      }, `${schemeName}-query`);
    }
  }

  const globalSecurity = Array.isArray(doc.security) ? doc.security : [];
  const hasGlobalAuth = globalSecurity.some((s) => s && typeof s === 'object' && Object.keys(s).length > 0);
  const paths = doc.paths && typeof doc.paths === 'object' ? doc.paths : {};
  const endpoints = [];
  const versionPrefixes = new Set();

  for (const [pathStr, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== 'object') continue;
    const verMatch = /^\/(v\d+)\b/i.exec(pathStr);
    if (verMatch) versionPrefixes.add(verMatch[1].toLowerCase());
    const pathParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];

    for (const [methodKey, op] of Object.entries(pathItem)) {
      const method = methodKey.toLowerCase();
      if (!HTTP_METHODS.has(method) || !op || typeof op !== 'object') continue;
      const epKey = `${method.toUpperCase()} ${pathStr}`;
      const opHasOwnSecurity = Array.isArray(op.security);
      const effectiveSecurity = opHasOwnSecurity ? op.security : globalSecurity;
      const isAuthenticated = opHasOwnSecurity
        ? effectiveSecurity.some((s) => s && typeof s === 'object' && Object.keys(s).length > 0)
        : hasGlobalAuth;
      const isDeprecated = Boolean(op.deprecated);
      const isAdminPath = ADMIN_PATH_RE.test(pathStr);
      const isSensitivePath = SENSITIVE_PATH_RE.test(pathStr);
      const isMutating = MUTATING_METHODS.has(method);

      const allParams = [...pathParams, ...(Array.isArray(op.parameters) ? op.parameters : [])]
        .map((p) => resolveRef(doc, p) ?? p)
        .filter((p) => p && typeof p === 'object');

      if (isAdminPath && !isAuthenticated) {
        addFinding({
          ruleId: 'API5-ADMIN-BFLA',
          owasp: 'API5:2023',
          severity: 'critical',
          endpoint: epKey,
          title: 'Privileged/admin endpoint lacks authentication',
          detail: `Administrative or internal route "${epKey}" has no security requirement.`,
          remediation: 'Enforce strict RBAC/ABAC authorization and restrict admin routes behind Zero Trust.',
        });
      } else if (!isAuthenticated && (isMutating || isSensitivePath)) {
        addFinding({
          ruleId: 'API2-NO-AUTH',
          owasp: 'API2:2023',
          severity: isMutating ? 'critical' : 'high',
          endpoint: epKey,
          title: isMutating ? 'Mutating endpoint missing authentication' : 'Sensitive read endpoint missing authentication',
          detail: opHasOwnSecurity
            ? `Operation "${epKey}" overrides global security with empty security: [].`
            : `Operation "${epKey}" has no operation-level or global security scheme.`,
          remediation: 'Attach a strong authentication scheme unless explicitly public by design.',
        });
      }

      if (BOLA_PARAM_RE.test(pathStr)) {
        const idParams = allParams.filter((p) => p.in === 'path' && BOLA_PARAM_RE.test(`{${String(p.name ?? '')}}`));
        const hasNumericId = idParams.some((p) => {
          const s = resolveRef(doc, p.schema) ?? p;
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
            remediation: 'Enforce server-side object ownership verification and prefer non-enumerable UUIDs.',
          });
        }
      }

      const reqSchemas = [];
      if (op.requestBody && typeof op.requestBody === 'object') {
        const rb = resolveRef(doc, op.requestBody) ?? op.requestBody;
        const content = rb.content && typeof rb.content === 'object' ? rb.content : {};
        for (const media of Object.values(content)) if (media?.schema) reqSchemas.push(media.schema);
      }
      for (const p of allParams) if (p.in === 'body' && p.schema) reqSchemas.push(p.schema);

      const massAssign = new Set();
      let unbounded = 0;
      for (const rs of reqSchemas) {
        for (const prop of collectSchemaProperties(doc, rs)) {
          if (MASS_ASSIGN_FIELD_RE.test(prop.name) && prop.schema.readOnly !== true) massAssign.add(prop.name);
          if (
            (prop.schema.type === 'string' && prop.schema.maxLength === undefined && !Array.isArray(prop.schema.enum)) ||
            (prop.schema.type === 'array' && prop.schema.maxItems === undefined)
          ) unbounded += 1;
        }
      }
      if (massAssign.size > 0) {
        const list = [...massAssign].sort();
        addFinding({
          ruleId: 'API3-MASS-ASSIGN',
          owasp: 'API3:2023',
          severity: 'high',
          endpoint: epKey,
          title: 'Privileged writable fields in request body (Mass Assignment)',
          detail: `Writable fields [${list.join(', ')}] appear without readOnly: true.`,
          remediation: 'Remove privileged attributes from client-writable DTOs.',
        }, list.join(','));
      }
      if (unbounded >= 2 && isMutating) {
        addFinding({
          ruleId: 'API4-UNBOUNDED-INPUT',
          owasp: 'API4:2023',
          severity: 'low',
          endpoint: epKey,
          title: 'Unbounded string/array request inputs',
          detail: `${unbounded} request fields lack maxLength/maxItems constraints.`,
          remediation: 'Define explicit maxLength, maxItems, and payload size caps.',
        });
      }

      const sensitiveResp = new Set();
      let returnsCollection = false;
      const responses = op.responses && typeof op.responses === 'object' ? op.responses : {};
      for (const [code, respRaw] of Object.entries(responses)) {
        if (!/^2\d\d$/.test(code)) continue;
        const resp = resolveRef(doc, respRaw);
        if (!resp) continue;
        const respSchemas = [];
        if (resp.schema) respSchemas.push(resp.schema);
        if (resp.content && typeof resp.content === 'object') {
          for (const media of Object.values(resp.content)) if (media?.schema) respSchemas.push(media.schema);
        }
        for (const rs of respSchemas) {
          if (isArrayResponse(doc, rs)) returnsCollection = true;
          for (const prop of collectSchemaProperties(doc, rs)) {
            if (SENSITIVE_RESP_FIELD_RE.test(prop.name)) sensitiveResp.add(prop.name);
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
          remediation: 'Strip secrets, password hashes, and unnecessary PII from response DTOs.',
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
            detail: `GET "${pathStr}" returns a list without limit/page/cursor parameters.`,
            remediation: 'Require bounded pagination to prevent resource exhaustion.',
          });
        }
      }
      if (isDeprecated) {
        addFinding({
          ruleId: 'API9-DEPRECATED-ACTIVE',
          owasp: 'API9:2023',
          severity: 'medium',
          endpoint: epKey,
          title: 'Deprecated endpoint still present in active spec',
          detail: `"${epKey}" is marked deprecated: true.`,
          remediation: 'Retire deprecated endpoints on a defined sunset schedule.',
        });
      }

      endpoints.push({ key: epKey, authenticated: isAuthenticated, deprecated: isDeprecated, sensitiveResponseFields: sensitiveList });
    }
  }

  if (versionPrefixes.size > 1) {
    const versions = [...versionPrefixes].sort();
    addFinding({
      ruleId: 'API9-LEGACY-VERSION',
      owasp: 'API9:2023',
      severity: 'low',
      endpoint: `SPEC ${versions.join(', ')}`,
      title: 'Multiple API major versions coexist in one specification',
      detail: `Spec exposes multiple version prefixes (${versions.join(', ')}).`,
      remediation: 'Inventory legacy versions and retire outdated API major versions.',
    }, versions.join(','));
  }

  return finalizeAudit(specKind, specHash, title, version, endpoints, findings);
}

function auditGraphqlIntrospection(schemaObj, specHash) {
  const findings = [];
  const endpoints = [];
  const seenFp = new Set();
  const addFinding = (f, tag = '') => {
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
    detail: 'A full GraphQL introspection payload (__schema) was supplied.',
    remediation: 'Disable GraphQL introspection in production environments.',
  });

  const types = Array.isArray(schemaObj.types) ? schemaObj.types : [];
  const queryTypeName = schemaObj.queryType?.name ?? 'Query';
  const mutationTypeName = schemaObj.mutationType?.name ?? 'Mutation';
  const typeMap = new Map();
  for (const t of types) if (typeof t?.name === 'string' && !t.name.startsWith('__')) typeMap.set(t.name, t);

  const unwrapTypeName = (t) => {
    let cur = t;
    let isList = false;
    for (let i = 0; i < 6 && cur; i++) {
      if (cur.kind === 'LIST') isList = true;
      if (typeof cur.name === 'string') return { name: cur.name, isList };
      cur = cur.ofType;
    }
    return { name: 'Unknown', isList };
  };

  for (const [rootName, kindLabel] of [[String(queryTypeName), 'Query'], [String(mutationTypeName), 'Mutation']]) {
    const rootType = typeMap.get(rootName);
    if (!rootType || !Array.isArray(rootType.fields)) continue;
    for (const field of rootType.fields) {
      const fName = String(field.name ?? '');
      if (!fName) continue;
      const epKey = `GQL ${kindLabel}.${fName}`;
      const args = Array.isArray(field.args) ? field.args : [];
      const ret = unwrapTypeName(field.type);
      const retType = typeMap.get(ret.name);
      const sensitiveResp = (retType?.fields ?? [])
        .map((rf) => String(rf.name ?? ''))
        .filter((n) => SENSITIVE_RESP_FIELD_RE.test(n))
        .sort();

      if (kindLabel === 'Mutation' && GQL_ADMIN_MUTATION_RE.test(fName)) {
        addFinding({
          ruleId: 'API5-ADMIN-BFLA',
          owasp: 'API5:2023',
          severity: 'critical',
          endpoint: epKey,
          title: 'Privileged GraphQL mutation requires function-level auth check',
          detail: `Mutation "${fName}" performs administrative/destructive action.`,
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
          remediation: 'Enforce cursor pagination and query depth/cost ceilings.',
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
          remediation: 'Remove sensitive fields from GraphQL types or enforce field-level authorization.',
        }, sensitiveResp.join(','));
      }
      endpoints.push({ key: epKey, authenticated: false, deprecated: Boolean(field.isDeprecated), sensitiveResponseFields: sensitiveResp });
    }
  }
  return finalizeAudit('graphql-introspection', specHash, 'GraphQL Introspection', 'introspection', endpoints, findings);
}

function auditGraphqlSdl(sdl, specHash) {
  const findings = [];
  const endpoints = [];
  const seenFp = new Set();
  const addFinding = (f, tag = '') => {
    const fingerprint = makeFingerprint(f.ruleId, f.endpoint, tag || f.title);
    if (seenFp.has(fingerprint)) return;
    seenFp.add(fingerprint);
    findings.push({ ...f, fingerprint });
  };

  const blockRe = /\b(type|input)\s+([A-Za-z_][A-Za-z0-9_]*)[^{]*\{([^}]*)\}/g;
  const typeFields = new Map();
  const inputFields = new Map();
  let m;
  while ((m = blockRe.exec(sdl)) !== null) {
    const lines = m[3].split(/\r?\n/).map((l) => l.replace(/#.*$/, '').trim()).filter(Boolean);
    if (m[1] === 'input') inputFields.set(m[2], lines);
    else typeFields.set(m[2], lines);
  }

  for (const [inputName, lines] of inputFields.entries()) {
    const joined = lines.join('\n');
    const bad = new Set();
    for (const fm of joined.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*:/g)) {
      if (MASS_ASSIGN_FIELD_RE.test(fm[1])) bad.add(fm[1]);
    }
    if (bad.size > 0) {
      const uniq = [...bad].sort();
      addFinding({
        ruleId: 'API3-MASS-ASSIGN',
        owasp: 'API3:2023',
        severity: 'high',
        endpoint: `GQL input.${inputName}`,
        title: 'Privileged fields in GraphQL input type',
        detail: `Input "${inputName}" allows client-supplied [${uniq.join(', ')}].`,
        remediation: 'Separate admin-only inputs from user-facing mutation schemas.',
      }, uniq.join(','));
    }
  }

  const sensitiveByType = new Map();
  for (const [typeName, lines] of typeFields.entries()) {
    if (typeName === 'Query' || typeName === 'Mutation' || typeName === 'Subscription') continue;
    const joined = lines.join('\n');
    const sens = new Set();
    for (const fm of joined.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*:/g)) {
      if (SENSITIVE_RESP_FIELD_RE.test(fm[1])) sens.add(fm[1]);
    }
    if (sens.size > 0) sensitiveByType.set(typeName, [...sens].sort());
  }

  for (const rootKind of ['Query', 'Mutation']) {
    for (const line of typeFields.get(rootKind) ?? []) {
      const fm = /^([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:\s*([^\s@]+)(.*)$/.exec(line);
      if (!fm) continue;
      const [, fieldName, argStr = '', returnSpec, directives = ''] = fm;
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
          remediation: 'Apply explicit authentication and RBAC directives/guards.',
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
            remediation: 'Add cursor/limit pagination and query depth limits.',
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
          remediation: 'Remove secret/PII fields or guard with field-level authorization.',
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
          remediation: 'Retire deprecated GraphQL fields after migration.',
        });
      }
      endpoints.push({ key: epKey, authenticated: hasAuthDir, deprecated: isDeprecated, sensitiveResponseFields: sensResp });
    }
  }

  if (!endpoints.length && !inputFields.size) {
    throw new UserError('Could not find OpenAPI paths or GraphQL Query/Mutation definitions in the supplied spec.');
  }
  return finalizeAudit('graphql-sdl', specHash, 'GraphQL SDL', 'sdl', endpoints, findings);
}

export function auditSpecText(rawInput) {
  const text = stripFences(rawInput);
  if (!text) throw new UserError('Spec input is empty.');
  if (text.length > MAX_SPEC_BYTES) throw new UserError(`Spec exceeds ${Math.round(MAX_SPEC_BYTES / 1024)} KB limit.`);
  const specHash = sha256Hex(text);

  if (text.startsWith('{')) {
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new UserError('Invalid JSON specification.');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new UserError('JSON specification root must be an object.');
    }
    if (typeof parsed.openapi === 'string' || typeof parsed.swagger === 'string' || (parsed.paths && typeof parsed.paths === 'object')) {
      return auditOpenApi(parsed, specHash);
    }
    const gqlSchema = parsed.__schema && typeof parsed.__schema === 'object' ? parsed.__schema : parsed.data?.__schema;
    if (gqlSchema && typeof gqlSchema === 'object') return auditGraphqlIntrospection(gqlSchema, specHash);
    throw new UserError('Unrecognized JSON schema: expected OpenAPI, Swagger, or GraphQL introspection.');
  }

  if (/\b(type|input)\s+[A-Za-z_][A-Za-z0-9_]*[^{]*\{/.test(text)) {
    return auditGraphqlSdl(text, specHash);
  }
  throw new UserError('Unrecognized specification format. Paste OpenAPI/Swagger JSON, GraphQL Introspection JSON, or GraphQL SDL.');
}

export function diffSnapshots(prev, next) {
  const prevMap = new Map((prev?.endpoints ?? []).map((e) => [e.key, e]));
  const nextMap = new Map((next?.endpoints ?? []).map((e) => [e.key, e]));

  const addedEndpoints = [];
  const addedUnauthenticated = [];
  const removedAuth = [];
  const newSensitiveFields = [];

  for (const [key, ep] of nextMap.entries()) {
    const before = prevMap.get(key);
    if (!before) {
      addedEndpoints.push(key);
      if (!ep.authenticated) addedUnauthenticated.push(key);
      if (ep.sensitiveResponseFields.length > 0) newSensitiveFields.push({ endpoint: key, fields: ep.sensitiveResponseFields });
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

export function renderMarkdownReport(specName, specHash, summary, findings) {
  const safe = (s) => String(s ?? '').replace(/[\r\n|]+/g, ' ').trim();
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

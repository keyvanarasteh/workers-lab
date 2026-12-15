// Batch validation for AuthDiff. The Workers copy (workers/batch.ts) must behave exactly the same;
// tests/fixtures/cases.json is run against both. Telegram Serverless has no URL or TextDecoder,
// so both copies parse URLs and UTF-8 by hand with the same strict rules.
import { utf8Length } from './engine/keyboard.js';

export const MAX_BATCH_BYTES = 262_144;
export const MAX_RECORDS = 300;
export const MAX_ROLES = 6;
export const MAX_JSON_KEYS = 200;
export const MAX_JSON_KEY_LEN = 128;

export const ALLOWED_METHODS = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'];
const PROBE_METHOD = { head: 'HEAD', options: 'OPTIONS', override: 'POST' };

export const ROLE_RE = /^[a-z][a-z0-9_]{0,15}$/;
export const REQ_RE = /^([A-Za-z0-9_.-]{1,64})(?::(head|options|override))?$/;
export const SHA256_RE = /^[a-f0-9]{64}$/;
export const JWT_RE = /eyJ[\w-]{4,}\.[\w-]{2,}\./;
const TELEGRAM_TOKEN_RE = /\d{6,12}:[A-Za-z0-9_-]{30,}/;
const AWS_KEY_RE = /AKIA[0-9A-Z]{16}/;
const SECRET_RUN_RE = /[A-Za-z0-9+/_-]{32,}/g;
export const SENSITIVE_PARAM_RE = /(token|key|secret|session|auth|password|sig)/i;

const ROOT_KEYS = new Set(['version', 'agent', 'label', 'roles', 'admin_roles', 'created_at', 'records']);
const RECORD_KEYS = new Set([
  'req', 'method', 'url', 'path_template', 'owner', 'admin_only', 'public', 'self', 'role',
  'status', 'body_len', 'json_keys', 'body_sha256', 'denied_hint', 'sensitive_keys',
]);

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const URL_RE = /^(https?):\/\/([^/?#@:\s]+)(?::([0-9]{1,5}))?(\/[A-Za-z0-9\-._~!$&'()*+,;=:@%/]*)?(?:\?([A-Za-z0-9\-._~!$&'()*+,;=:@%/?]*))?$/;
const SCOPE_RE = /^(\*\.)?([^:]+)(?::([0-9]{1,5}))?$/;

export function utf8ByteLength(text) {
  return utf8Length(text);
}

/** Strict UTF-8 decoder (no TextDecoder on Telegram Serverless). Returns null on any invalid sequence. */
export function decodeUtf8Strict(bytes) {
  let out = '';
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i];
    let cp;
    let need;
    if (b0 < 0x80) { cp = b0; need = 0; }
    else if (b0 >= 0xc2 && b0 <= 0xdf) { cp = b0 & 0x1f; need = 1; }
    else if (b0 >= 0xe0 && b0 <= 0xef) { cp = b0 & 0x0f; need = 2; }
    else if (b0 >= 0xf0 && b0 <= 0xf4) { cp = b0 & 0x07; need = 3; }
    else return null;
    for (let k = 1; k <= need; k++) {
      const b = bytes[i + k];
      if (b === undefined || (b & 0xc0) !== 0x80) return null;
      cp = (cp << 6) | (b & 0x3f);
    }
    if ((need === 2 && cp < 0x800) || (need === 3 && (cp < 0x10000 || cp > 0x10ffff))) return null;
    if (cp >= 0xd800 && cp <= 0xdfff) return null;
    if (cp >= 0x10000) {
      const off = cp - 0x10000;
      out += String.fromCharCode(0xd800 + (off >> 10), 0xdc00 + (off & 0x3ff));
    } else {
      out += String.fromCharCode(cp);
    }
    i += need + 1;
  }
  return out;
}

function isPlainObject(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function validHostname(h) {
  if (h.length < 1 || h.length > 253) return false;
  if (/^[0-9.]+$/.test(h)) {
    const parts = h.split('.');
    return parts.length === 4 && parts.every((p) => /^(0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255);
  }
  return h.split('.').every((label) => LABEL_RE.test(label)) && /[a-z]/.test(h);
}

/** `tok%65n` must be seen as `token` by the sensitive-parameter check. */
export function pctDecode(s) {
  return s.replace(/%([0-9a-fA-F]{2})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)));
}

function validPort(p) {
  return /^[1-9][0-9]{0,4}$/.test(p) && Number(p) <= 65535;
}

/**
 * Parses an http(s) URL with one strict grammar shared by both halves: lowercase-insensitive DNS name or
 * canonical dotted IPv4, optional port without leading zeros, no userinfo, no fragment, no spaces.
 * `host` is `hostname:effectivePort` (80/443 filled in) so scope matching is exact.
 */
export function parseHttpUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  const m = URL_RE.exec(rawUrl);
  if (!m) return null;
  const scheme = m[1].toLowerCase();
  const hostname = m[2].toLowerCase();
  if (!validHostname(hostname)) return null;
  if (m[3] !== undefined && !validPort(m[3])) return null;
  const port = m[3] ?? (scheme === 'https' ? '443' : '80');
  const path = m[4] ?? '/';
  const query = m[5] ?? '';
  const queryParts = query === '' ? [] : query.split('&');
  const queryParamNames = queryParts.map((p) => pctDecode(p.split('=')[0] ?? ''));
  return { hostname, port, host: `${hostname}:${port}`, path, query, queryParamNames };
}

/** Normalizes a scope entry: `host`, `host:port`, `*.domain` or `*.domain:port`. IPv4 wildcards are refused. */
export function normalizeScopeEntry(raw) {
  if (typeof raw !== 'string') return null;
  const s = raw.trim().toLowerCase();
  if (!s || s.length > 260) return null;
  const m = SCOPE_RE.exec(s);
  if (!m) return null;
  const wildcard = Boolean(m[1]);
  const hostname = m[2];
  if (!validHostname(hostname)) return null;
  if (wildcard && (/^[0-9.]+$/.test(hostname) || !hostname.includes('.'))) return null;
  if (m[3] !== undefined && !validPort(m[3])) return null;
  return s;
}

/** Does `hostname:port` match one normalized scope entry? An entry without a port matches any port. */
export function hostMatchesScope(target, entry) {
  const m = SCOPE_RE.exec(entry);
  if (!m) return false;
  const wildcard = Boolean(m[1]);
  const entryHost = m[2];
  const entryPort = m[3] ?? null;
  const idx = target.lastIndexOf(':');
  const tHost = idx === -1 ? target : target.slice(0, idx);
  const tPort = idx === -1 ? null : target.slice(idx + 1);
  if (entryPort !== null && entryPort !== tPort) return false;
  if (wildcard) return tHost.length > entryHost.length + 1 && tHost.endsWith(`.${entryHost}`);
  return tHost === entryHost;
}

export function isHostInScope(target, scopeHosts) {
  for (const raw of scopeHosts) {
    const entry = normalizeScopeEntry(raw);
    if (entry && hostMatchesScope(target, entry)) return true;
  }
  return false;
}

/** A run of 32+ base64/hex-like chars counts as a secret when it is 64+ long, pure hex, or mixes upper, lower and digits. */
function hasSecretRun(text) {
  const runs = text.match(SECRET_RUN_RE) ?? [];
  return runs.some((r) => r.length >= 64 || /^[a-f0-9]+$/i.test(r) || (/[A-Z]/.test(r) && /[a-z]/.test(r) && /[0-9]/.test(r)));
}

export function looksTokenLike(text) {
  return JWT_RE.test(text) || TELEGRAM_TOKEN_RE.test(text) || AWS_KEY_RE.test(text) || hasSecretRun(text);
}

/** URLs and path templates are checked part by part, so long ordinary paths and key=value pairs pass. */
export function urlLooksTokenLike(text) {
  if (JWT_RE.test(text) || TELEGRAM_TOKEN_RE.test(text) || AWS_KEY_RE.test(text)) return true;
  return text.split(/[/?&#=]/).some((part) => hasSecretRun(part));
}

function stringList(value, maxLen) {
  if (!Array.isArray(value) || value.length > MAX_JSON_KEYS) return null;
  for (const item of value) {
    if (typeof item !== 'string' || item.length === 0 || item.length > maxLen) return null;
  }
  return value.slice();
}

function fail(code, message, target) {
  return target === undefined ? { ok: false, code, message } : { ok: false, code, message, target };
}

const optBool = (v) => (v === undefined ? false : v);

/**
 * Validates a parsed batch: strict schema (unknown keys refused, so nothing nested is ever walked),
 * per-request consistency, token-like rejection, then the fail-closed scope check on every record host.
 */
export function validateParsedBatch(parsed, scopeHosts) {
  if (!isPlainObject(parsed)) return fail('BAD_SCHEMA', 'Batch root must be a JSON object.');
  if (parsed.version !== 1) return fail('BAD_VERSION', 'Unsupported batch version; expected 1.');
  for (const k of Object.keys(parsed)) {
    if (!ROOT_KEYS.has(k)) return fail('BAD_SCHEMA', `Unknown batch field "${k.slice(0, 32)}".`);
  }

  const agent = parsed.agent ?? 'unknown';
  const label = parsed.label ?? '';
  const createdAt = parsed.created_at ?? '';
  if (typeof agent !== 'string' || agent.length < 1 || agent.length > 64) return fail('BAD_SCHEMA', 'Invalid agent.');
  if (typeof label !== 'string' || label.length > 128) return fail('BAD_SCHEMA', 'Invalid label.');
  if (typeof createdAt !== 'string' || createdAt.length > 64) return fail('BAD_SCHEMA', 'Invalid created_at.');

  if (!Array.isArray(parsed.roles) || parsed.roles.length < 1 || parsed.roles.length > MAX_ROLES) {
    return fail('BAD_SCHEMA', `roles must contain 1..${MAX_ROLES} entries.`);
  }
  const roles = [];
  const roleSet = new Set();
  for (const r of parsed.roles) {
    if (typeof r !== 'string' || !ROLE_RE.test(r) || roleSet.has(r)) return fail('BAD_SCHEMA', 'Invalid or duplicate role.');
    roleSet.add(r);
    roles.push(r);
  }

  let adminRoles;
  if (parsed.admin_roles === undefined) {
    adminRoles = roleSet.has('admin') ? ['admin'] : [];
  } else {
    if (!Array.isArray(parsed.admin_roles) || parsed.admin_roles.some((r) => typeof r !== 'string' || !roleSet.has(r))) {
      return fail('BAD_SCHEMA', 'admin_roles must list roles of this batch.');
    }
    adminRoles = [...new Set(parsed.admin_roles)];
  }

  if (!Array.isArray(parsed.records) || parsed.records.length < 1 || parsed.records.length > MAX_RECORDS) {
    return fail('BAD_SCHEMA', `records must contain 1..${MAX_RECORDS} entries.`);
  }

  const records = [];
  const hosts = [];
  const seen = new Set();
  const shape = new Map();

  for (const rec of parsed.records) {
    if (!isPlainObject(rec)) return fail('BAD_SCHEMA', 'Each record must be an object.');
    for (const k of Object.keys(rec)) {
      if (!RECORD_KEYS.has(k)) return fail('BAD_SCHEMA', `Unknown record field "${k.slice(0, 32)}".`);
    }
    const reqMatch = typeof rec.req === 'string' ? REQ_RE.exec(rec.req) : null;
    if (!reqMatch) return fail('BAD_SCHEMA', 'Invalid record.req.');
    if (typeof rec.method !== 'string' || !ALLOWED_METHODS.includes(rec.method)) return fail('BAD_SCHEMA', 'Invalid record.method.');
    const probe = reqMatch[2];
    if (probe !== undefined && PROBE_METHOD[probe] !== rec.method) {
      return fail('BAD_SCHEMA', `A ":${probe}" probe must use ${PROBE_METHOD[probe]}.`);
    }
    if (typeof rec.url !== 'string' || rec.url.length > 2048) return fail('BAD_SCHEMA', 'Invalid record.url.');
    const url = parseHttpUrl(rec.url);
    if (!url) return fail('BAD_SCHEMA', 'Malformed or non-canonical record.url.');
    if (typeof rec.path_template !== 'string' || rec.path_template.length < 1 || rec.path_template.length > 256) {
      return fail('BAD_SCHEMA', 'Invalid record.path_template.');
    }
    if (typeof rec.role !== 'string' || !roleSet.has(rec.role)) return fail('BAD_SCHEMA', 'record.role must be in roles.');

    const owner = rec.owner === undefined ? null : rec.owner;
    if (owner !== null && (typeof owner !== 'string' || !roleSet.has(owner))) return fail('BAD_SCHEMA', 'record.owner must be null or in roles.');
    const adminOnly = optBool(rec.admin_only);
    const isPublic = optBool(rec.public);
    const isSelf = optBool(rec.self);
    const deniedHint = optBool(rec.denied_hint);
    if ([adminOnly, isPublic, isSelf, deniedHint].some((b) => typeof b !== 'boolean')) return fail('BAD_SCHEMA', 'Flags must be booleans.');
    if ([isPublic, adminOnly, isSelf, owner !== null].filter(Boolean).length > 1) {
      return fail('BAD_SCHEMA', 'A request is at most one of: public, admin_only, self, owned.');
    }

    if (!Number.isInteger(rec.status) || rec.status < 0 || rec.status > 599) return fail('BAD_SCHEMA', 'record.status must be an integer 0..599.');
    if (!Number.isInteger(rec.body_len) || rec.body_len < 0 || rec.body_len > 100_000_000) return fail('BAD_SCHEMA', 'Invalid record.body_len.');
    const jsonKeys = stringList(rec.json_keys, MAX_JSON_KEY_LEN);
    if (!jsonKeys) return fail('BAD_SCHEMA', 'Invalid record.json_keys.');
    const sensitiveKeys = rec.sensitive_keys === undefined ? [] : stringList(rec.sensitive_keys, 64);
    if (!sensitiveKeys) return fail('BAD_SCHEMA', 'Invalid record.sensitive_keys.');
    if (typeof rec.body_sha256 !== 'string' || !SHA256_RE.test(rec.body_sha256)) return fail('BAD_SCHEMA', 'Invalid record.body_sha256.');

    const key = `${rec.req}\u0000${rec.role}`;
    if (seen.has(key)) return fail('BAD_SCHEMA', 'Duplicate record for the same req and role.');
    seen.add(key);
    const sig = [rec.method, rec.path_template, owner, adminOnly, isPublic, isSelf].join('\u0000');
    const prev = shape.get(rec.req);
    if (prev !== undefined && prev !== sig) return fail('BAD_SCHEMA', 'Records of one req must agree on method, template and flags.');
    shape.set(rec.req, sig);

    records.push({
      req: rec.req, method: rec.method, url: rec.url, path_template: rec.path_template, owner,
      admin_only: adminOnly, public: isPublic, self: isSelf, role: rec.role, status: rec.status,
      body_len: rec.body_len, json_keys: jsonKeys, body_sha256: rec.body_sha256, denied_hint: deniedHint,
      sensitive_keys: sensitiveKeys,
    });
    hosts.push(url);
  }

  // Token-like material: only known string fields exist now (strict schema), so this walk is flat.
  const plain = [agent, label, createdAt, ...roles];
  for (const r of records) plain.push(r.req, r.role, ...(r.owner ? [r.owner] : []), ...r.json_keys, ...r.sensitive_keys);
  if (plain.some(looksTokenLike)) return fail('TOKEN_LIKE', 'Batch contains token-like material.');
  for (let i = 0; i < records.length; i++) {
    if (urlLooksTokenLike(records[i].url) || urlLooksTokenLike(records[i].path_template)) {
      return fail('TOKEN_LIKE', 'A URL or path template contains token-like material.');
    }
    if (hosts[i].queryParamNames.some((n) => SENSITIVE_PARAM_RE.test(n))) {
      return fail('TOKEN_LIKE', 'A record URL carries a sensitive query parameter.');
    }
  }

  // Fail closed: empty scope refuses everything; one out-of-scope host refuses the whole batch.
  const scope = scopeHosts.map(normalizeScopeEntry).filter((s) => s !== null);
  if (scope.length === 0) return fail('SCOPE_EMPTY', 'Scope allow-list is empty.');
  for (const h of hosts) {
    if (!isHostInScope(h.host, scope)) return fail('OUT_OF_SCOPE', `Host "${h.host}" is outside the configured scope.`, h.host);
  }

  const targetHosts = [...new Set(hosts.map((h) => h.host))];
  return {
    ok: true,
    batch: { version: 1, agent, label, roles, admin_roles: adminRoles, created_at: createdAt, records },
    targetHosts,
    targetHost: targetHosts.join(','),
  };
}

/** Raw payload in strict order: size -> UTF-8 -> JSON -> schema -> token-like -> scope. */
export function validateRawBatch(raw, scopeHosts, maxBytes = MAX_BATCH_BYTES) {
  const bytes = typeof raw === 'string' ? utf8ByteLength(raw) : raw.byteLength;
  if (bytes > maxBytes) return fail('TOO_LARGE', `Payload exceeds ${maxBytes} bytes.`);
  let text = typeof raw === 'string' ? raw : decodeUtf8Strict(raw);
  if (text === null) return fail('BAD_JSON', 'Payload is not valid UTF-8.');
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return fail('BAD_JSON', 'Malformed JSON payload.');
  }
  return validateParsedBatch(parsed, scopeHosts);
}

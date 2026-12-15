export const MAX_BATCH_BYTES = 262_144;
export const MIN_RECORDS = 1;
export const MAX_RECORDS = 300;
export const MIN_ROLES = 1;
export const MAX_ROLES = 6;
export const MAX_JSON_KEYS = 200;
export const MAX_JSON_KEY_LEN = 128;

export const ALLOWED_METHODS = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'] as const;
export type HttpMethod = (typeof ALLOWED_METHODS)[number];

export const ROLE_RE = /^[a-z][a-z0-9_]{0,15}$/;
export const SHA256_RE = /^[a-f0-9]{64}$/;
export const JWT_RE = /eyJ[\w-]{8,}\.[\w-]{8,}\./;
export const LONG_SECRET_RE = /[A-Za-z0-9+/_=-]{40,}/;
/** For `url` and `path_template`: test each path segment / query part on its own, so long ordinary paths pass. */
export const SEGMENT_SECRET_RE = /[A-Za-z0-9+_=-]{40,}/;
const URLISH_FIELDS = new Set(['url', 'path_template']);
export const SENSITIVE_QUERY_PARAM_RE = /(token|key|secret|session|auth|password|sig)/i;

const SCOPE_RE =
  /^(\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*(?::(\d{1,5}))?$/;

export type BatchErrorCode =
  | 'TOO_LARGE'
  | 'BAD_JSON'
  | 'BAD_VERSION'
  | 'BAD_SCHEMA'
  | 'TOKEN_LIKE'
  | 'SCOPE_EMPTY'
  | 'OUT_OF_SCOPE';

export interface BatchRecord {
  req: string;
  method: HttpMethod;
  url: string;
  path_template: string;
  owner: string | null;
  admin_only: boolean;
  public: boolean;
  /** the response is the caller's own data (e.g. /whoami): never BOLA or FIELD_LEAK */
  self: boolean;
  role: string;
  status: number;
  body_len: number;
  json_keys: string[];
  body_sha256: string;
  denied_hint: boolean;
  sensitive_keys: string[];
}

export interface AuthDiffBatch {
  version: 1;
  agent: string;
  label: string;
  roles: string[];
  created_at: string;
  records: BatchRecord[];
}

export type BatchValidationResult =
  | { ok: true; batch: AuthDiffBatch; targetHost: string }
  | { ok: false; code: BatchErrorCode; message: string; target?: string };

export type BodyReadResult =
  | { ok: true; raw: string; bytes: number }
  | { ok: false; code: 'TOO_LARGE'; message: string };

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function utf8ByteLength(text: string): number {
  return encoder.encode(text).byteLength;
}

/** Reads an HTTP request body while enforcing a hard byte cap before any JSON parsing. */
export async function readBodyWithLimit(request: Request, maxBytes = MAX_BATCH_BYTES): Promise<BodyReadResult> {
  const clHeader = request.headers.get('content-length');
  if (clHeader !== null) {
    const cl = Number(clHeader.trim());
    if (Number.isFinite(cl) && cl > maxBytes) {
      return { ok: false, code: 'TOO_LARGE', message: `Payload exceeds ${maxBytes} bytes.` };
    }
  }

  if (!request.body) {
    const buf = await request.arrayBuffer();
    if (buf.byteLength > maxBytes) {
      return { ok: false, code: 'TOO_LARGE', message: `Payload exceeds ${maxBytes} bytes.` };
    }
    return { ok: true, raw: decoder.decode(buf), bytes: buf.byteLength };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      return { ok: false, code: 'TOO_LARGE', message: `Payload exceeds ${maxBytes} bytes.` };
    }
    chunks.push(value);
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return { ok: true, raw: decoder.decode(combined), bytes: total };
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** Parses and normalizes an http(s) URL; rejects userinfo and non-HTTP schemes. */
export function parseHttpUrl(rawUrl: string): { host: string; queryParamNames: string[] } | null {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  if (!u.hostname || u.username || u.password) return null;
  const host = u.host.toLowerCase();
  const queryParamNames: string[] = [];
  for (const key of u.searchParams.keys()) {
    queryParamNames.push(key);
  }
  return { host, queryParamNames };
}

/** Validates and normalizes a scope allow-list entry (`host`, `host:port`, or `*.domain[:port]`). */
export function normalizeScopeEntry(raw: string): string | null {
  const s = raw.trim().toLowerCase();
  if (!s || s.length > 255) return null;
  const match = SCOPE_RE.exec(s);
  if (!match) return null;
  const wildcard = Boolean(match[1]);
  const portStr = match[2];
  if (portStr !== undefined) {
    const port = Number(portStr);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  }
  const hostPart = portStr !== undefined ? s.slice(0, -(portStr.length + 1)) : s;
  if (wildcard) {
    const domain = hostPart.slice(2);
    if (!domain.includes('.')) return null;
  }
  return s;
}

function splitHostPort(hostWithPort: string): { hostname: string; port: string | null } {
  if (hostWithPort.startsWith('[')) {
    const closeIdx = hostWithPort.indexOf(']');
    if (closeIdx !== -1) {
      const hostname = hostWithPort.slice(0, closeIdx + 1);
      const rest = hostWithPort.slice(closeIdx + 1);
      if (rest.startsWith(':')) return { hostname, port: rest.slice(1) };
      return { hostname, port: null };
    }
  }
  const colonIdx = hostWithPort.indexOf(':');
  if (colonIdx === -1) return { hostname: hostWithPort, port: null };
  return { hostname: hostWithPort.slice(0, colonIdx), port: hostWithPort.slice(colonIdx + 1) };
}

/** Checks whether a normalized `host[:port]` matches a single normalized scope entry. */
export function hostMatchesScope(urlHost: string, scopeEntry: string): boolean {
  const target = splitHostPort(urlHost.toLowerCase());
  const entry = splitHostPort(scopeEntry.toLowerCase());
  if (entry.port !== null && target.port !== entry.port) return false;
  if (entry.hostname.startsWith('*.')) {
    const suffix = entry.hostname.slice(1);
    return target.hostname.endsWith(suffix) && target.hostname.length > suffix.length;
  }
  return target.hostname === entry.hostname;
}

/** Returns true if the target host matches at least one normalized entry in `scopeHosts`. */
export function isHostInScope(urlHost: string, scopeHosts: readonly string[]): boolean {
  for (const rawEntry of scopeHosts) {
    const entry = normalizeScopeEntry(rawEntry);
    if (entry && hostMatchesScope(urlHost, entry)) return true;
  }
  return false;
}

/** A URL or path template is token-like if it holds a JWT, or one path segment / query part looks like a secret. */
export function urlLooksTokenLike(value: string): boolean {
  if (JWT_RE.test(value)) return true;
  return value.split(/[/?&#]/).some((part) => SEGMENT_SECRET_RE.test(part));
}

function hasTokenLikeString(value: unknown, skipShaKey = false): boolean {
  if (typeof value === 'string') {
    return JWT_RE.test(value) || LONG_SECRET_RE.test(value);
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      if (hasTokenLikeString(item, skipShaKey)) return true;
    }
    return false;
  }
  if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (skipShaKey && k === 'body_sha256') continue;
      if (URLISH_FIELDS.has(k) && typeof v === 'string') {
        if (urlLooksTokenLike(v)) return true;
        continue;
      }
      if (hasTokenLikeString(v, skipShaKey)) return true;
    }
  }
  return false;
}

function parseStringList(value: unknown, maxLen: number): string[] | null {
  if (!Array.isArray(value) || value.length > MAX_JSON_KEYS) return null;
  const out: string[] = [];
  for (const item of value) {
    if (typeof item !== 'string' || item.length === 0 || item.length > maxLen) return null;
    out.push(item);
  }
  return out;
}

function fail(code: BatchErrorCode, message: string, target?: string): BatchValidationResult {
  return target !== undefined ? { ok: false, code, message, target } : { ok: false, code, message };
}

/** Validates an already-parsed JSON value against schema, token-like check, and scope allow-list. */
export function validateParsedBatch(parsed: unknown, scopeHosts: readonly string[]): BatchValidationResult {
  if (!isPlainObject(parsed)) {
    return fail('BAD_SCHEMA', 'Batch root must be a JSON object.');
  }
  if (parsed.version !== 1) {
    return fail('BAD_VERSION', 'Unsupported batch version; expected 1.');
  }

  let agent = 'unknown';
  if (parsed.agent !== undefined) {
    if (typeof parsed.agent !== 'string' || parsed.agent.length < 1 || parsed.agent.length > 64) {
      return fail('BAD_SCHEMA', 'Invalid agent string.');
    }
    agent = parsed.agent;
  }

  let label = '';
  if (parsed.label !== undefined) {
    if (typeof parsed.label !== 'string' || parsed.label.length > 128) {
      return fail('BAD_SCHEMA', 'Invalid label string.');
    }
    label = parsed.label;
  }

  let created_at = '';
  if (parsed.created_at !== undefined) {
    if (typeof parsed.created_at !== 'string' || parsed.created_at.length > 64) {
      return fail('BAD_SCHEMA', 'Invalid created_at string.');
    }
    created_at = parsed.created_at;
  }

  if (!Array.isArray(parsed.roles) || parsed.roles.length < MIN_ROLES || parsed.roles.length > MAX_ROLES) {
    return fail('BAD_SCHEMA', `roles must contain ${MIN_ROLES}..${MAX_ROLES} entries.`);
  }
  const roleSet = new Set<string>();
  const roles: string[] = [];
  for (const r of parsed.roles) {
    if (typeof r !== 'string' || !ROLE_RE.test(r) || roleSet.has(r)) {
      return fail('BAD_SCHEMA', 'Invalid or duplicate role name.');
    }
    roleSet.add(r);
    roles.push(r);
  }

  if (!Array.isArray(parsed.records) || parsed.records.length < MIN_RECORDS || parsed.records.length > MAX_RECORDS) {
    return fail('BAD_SCHEMA', `records must contain ${MIN_RECORDS}..${MAX_RECORDS} entries.`);
  }

  const parsedUrls: { host: string; queryParamNames: string[] }[] = [];
  const records: BatchRecord[] = [];

  for (const rec of parsed.records) {
    if (!isPlainObject(rec)) return fail('BAD_SCHEMA', 'Each record must be an object.');

    if (typeof rec.req !== 'string' || rec.req.length < 1 || rec.req.length > 128) {
      return fail('BAD_SCHEMA', 'Invalid record.req.');
    }
    if (typeof rec.method !== 'string' || !(ALLOWED_METHODS as readonly string[]).includes(rec.method)) {
      return fail('BAD_SCHEMA', 'Invalid record.method.');
    }
    if (typeof rec.url !== 'string' || rec.url.length < 1 || rec.url.length > 2048) {
      return fail('BAD_SCHEMA', 'Invalid record.url.');
    }
    const urlInfo = parseHttpUrl(rec.url);
    if (!urlInfo) return fail('BAD_SCHEMA', 'Malformed record.url.');

    if (typeof rec.path_template !== 'string' || rec.path_template.length < 1 || rec.path_template.length > 256) {
      return fail('BAD_SCHEMA', 'Invalid record.path_template.');
    }

    let owner: string | null = null;
    if (rec.owner !== undefined && rec.owner !== null) {
      if (typeof rec.owner !== 'string' || !roleSet.has(rec.owner)) {
        return fail('BAD_SCHEMA', 'record.owner must be null or in roles.');
      }
      owner = rec.owner;
    }

    const admin_only = rec.admin_only === undefined ? false : rec.admin_only;
    if (typeof admin_only !== 'boolean') return fail('BAD_SCHEMA', 'Invalid record.admin_only.');

    const isPublic = rec.public === undefined ? false : rec.public;
    if (typeof isPublic !== 'boolean') return fail('BAD_SCHEMA', 'Invalid record.public.');

    const isSelf = rec.self === undefined ? false : rec.self;
    if (typeof isSelf !== 'boolean') return fail('BAD_SCHEMA', 'Invalid record.self.');
    if (isSelf && owner !== null) return fail('BAD_SCHEMA', 'A self request cannot have an owner.');

    if (typeof rec.role !== 'string' || !roleSet.has(rec.role)) {
      return fail('BAD_SCHEMA', 'record.role must be in roles.');
    }

    if (typeof rec.status !== 'number' || !Number.isInteger(rec.status) || rec.status < 0 || rec.status > 599) {
      return fail('BAD_SCHEMA', 'record.status must be an integer 0..599.');
    }

    if (
      typeof rec.body_len !== 'number' ||
      !Number.isInteger(rec.body_len) ||
      rec.body_len < 0 ||
      rec.body_len > 100_000_000
    ) {
      return fail('BAD_SCHEMA', 'record.body_len must be a non-negative integer.');
    }

    const json_keys = parseStringList(rec.json_keys, MAX_JSON_KEY_LEN);
    if (!json_keys) return fail('BAD_SCHEMA', 'Invalid record.json_keys.');

    if (typeof rec.body_sha256 !== 'string' || !SHA256_RE.test(rec.body_sha256)) {
      return fail('BAD_SCHEMA', 'Invalid record.body_sha256.');
    }

    const denied_hint = rec.denied_hint === undefined ? false : rec.denied_hint;
    if (typeof denied_hint !== 'boolean') return fail('BAD_SCHEMA', 'Invalid record.denied_hint.');

    const sensitive_keys =
      rec.sensitive_keys === undefined ? [] : parseStringList(rec.sensitive_keys, MAX_JSON_KEY_LEN);
    if (!sensitive_keys) return fail('BAD_SCHEMA', 'Invalid record.sensitive_keys.');

    parsedUrls.push(urlInfo);
    records.push({
      req: rec.req,
      method: rec.method as HttpMethod,
      url: rec.url,
      path_template: rec.path_template,
      owner,
      admin_only,
      public: isPublic,
      self: isSelf,
      role: rec.role,
      status: rec.status,
      body_len: rec.body_len,
      json_keys,
      body_sha256: rec.body_sha256,
      denied_hint,
      sensitive_keys,
    });
  }

  // Step 5: reject token-like data anywhere except body_sha256, plus sensitive query params.
  for (const [k, v] of Object.entries(parsed)) {
    if (k === 'records') {
      if (hasTokenLikeString(v, true)) {
        return fail('TOKEN_LIKE', 'Batch contains token-like material.');
      }
    } else if (hasTokenLikeString(v, false)) {
      return fail('TOKEN_LIKE', 'Batch contains token-like material.');
    }
  }
  for (const u of parsedUrls) {
    for (const param of u.queryParamNames) {
      if (SENSITIVE_QUERY_PARAM_RE.test(param)) {
        return fail('TOKEN_LIKE', 'Record URL contains a sensitive query parameter.');
      }
    }
  }

  // Step 6: fail closed when scope is empty or any record host is outside scope.
  const normalizedScope = scopeHosts.map(normalizeScopeEntry).filter((s): s is string => s !== null);
  if (normalizedScope.length === 0) {
    return fail('SCOPE_EMPTY', 'Scope allow-list is empty.');
  }

  for (const u of parsedUrls) {
    if (!isHostInScope(u.host, normalizedScope)) {
      return fail('OUT_OF_SCOPE', `Host "${u.host}" is outside the configured scope.`, u.host);
    }
  }

  return {
    ok: true,
    batch: { version: 1, agent, label, roles, created_at, records },
    targetHost: parsedUrls[0]!.host,
  };
}

/** Validates a raw UTF-8 batch payload in strict order: size -> JSON -> version -> schema -> token-like -> scope. */
export function validateRawBatch(
  raw: string | Uint8Array,
  scopeHosts: readonly string[],
  maxBytes = MAX_BATCH_BYTES,
): BatchValidationResult {
  const bytes = typeof raw === 'string' ? utf8ByteLength(raw) : raw.byteLength;
  if (bytes > maxBytes) {
    return fail('TOO_LARGE', `Payload exceeds ${maxBytes} bytes.`);
  }

  const text = typeof raw === 'string' ? raw : decoder.decode(raw);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return fail('BAD_JSON', 'Malformed JSON payload.');
  }

  return validateParsedBatch(parsed, scopeHosts);
}

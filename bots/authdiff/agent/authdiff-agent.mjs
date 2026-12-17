#!/usr/bin/env node
/**
 * AuthDiff local agent — runs ONLY inside your own os-lab VM, against your own lab target.
 *
 * It replays a declared request list once per role, keeps only a privacy-safe summary of every answer
 * (status, length, JSON key names, SHA-256 of the canonical body, a "denied" hint, sensitive key NAMES),
 * validates the batch with the bot's own validator, signs it with HMAC-SHA256 and sends it to the bot.
 * Bodies, values and tokens never leave the VM.
 *
 *   node authdiff-agent.mjs --config lab.config.json --plan                 # print the calls, send NOTHING
 *   node authdiff-agent.mjs --config lab.config.json --out run.json         # run against the lab, save the batch
 *   node authdiff-agent.mjs --config lab.config.json --send                 # run, then sign and send to Workers
 *   node authdiff-agent.mjs --from-har session.har --config draft.json      # draft a config from a browser HAR, send NOTHING
 *   add --allow-destructive to permit POST/PUT/PATCH/DELETE and the method-override probe (lab only)
 *
 * Zero dependencies: Node 18+ built-ins only.
 */
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ALLOWED_METHODS, MAX_RECORDS, isHostInScope, normalizeScopeEntry, parseHttpUrl, validateRawBatch,
} from '../tgcloud/tgcloud/lib/batch.js';

export const AGENT_VERSION = 'authdiff-agent/1.0';
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const MAX_KEY_DEPTH = 6;
const MAX_KEYS = 200;
const MAX_ARRAY_ITEMS = 50;
const MAX_READ_BYTES = 2 * 1024 * 1024;
/** Soft-deny messages are short; long data bodies are never scanned for deny words. */
const DENY_SCAN_MAX = 2048;
const ROLE_RE = /^[a-z][a-z0-9_]{0,15}$/;
const REQ_ID_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const LAB_NAME_RE = /(^localhost$|\.(local|lab|test|internal|localhost)$)/;

/** Is this hostname a lab address? RFC1918, loopback, or a .local/.lab/.test/.internal name. */
export function isLabHost(hostname) {
  const h = hostname.replace(/^\*\./, '');
  const ip = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(h);
  if (ip) {
    const [a, b] = [Number(ip[1]), Number(ip[2])];
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  return LAB_NAME_RE.test(h);
}

/** Minimal `.env` reader: `[export ]KEY=VALUE`, `#` comments, optional quotes. Never prints values. */
export function parseEnv(text) {
  const out = {};
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (!m || line.trimStart().startsWith('#')) continue;
    let v = m[2];
    const quoted = /^(['"])(.*)\1$/.exec(v);
    v = quoted ? quoted[2] : v.replace(/\s+#.*$/, '');
    out[m[1]] = v;
  }
  return out;
}

/** JSON with object keys sorted at every level, so the same data always hashes the same. Throws when too deep. */
export function canonicalJson(value, depth = 0) {
  if (depth > 200) throw new Error('too deep');
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v, depth + 1)).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k], depth + 1)}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

/** Dotted key paths, arrays as `[]`, depth ≤ 6, ≤ 200, sorted keys, first 50 array items. Only NAMES. */
export function collectJsonKeys(value) {
  const keys = new Set();
  const walk = (v, prefix, depth) => {
    if (depth > MAX_KEY_DEPTH || keys.size >= MAX_KEYS) return;
    if (Array.isArray(v)) {
      for (const item of v.slice(0, MAX_ARRAY_ITEMS)) walk(item, `${prefix}[]`, depth + 1);
    } else if (v && typeof v === 'object') {
      for (const k of Object.keys(v).sort()) {
        if (k === '') continue;
        const path = prefix ? `${prefix}.${k}` : k;
        if (keys.size < MAX_KEYS && path.length <= 128) keys.add(path);
        walk(v[k], path, depth + 1);
      }
    }
  };
  walk(value, '', 0);
  return [...keys].sort();
}

const normKey = (k) => (k.split('.').pop() ?? k).replace(/\[\]/g, '').toLowerCase().replace(/[^a-z0-9]/g, '');

/** Reduces one HTTP answer to the summary the bot is allowed to see. `truncated` = body was cut at 2 MiB. */
export function summarizeBody(text, status, cfg, truncated = false) {
  let parsed;
  let isJson = false;
  if (!truncated) {
    try {
      parsed = JSON.parse(text);
      isJson = parsed !== null && typeof parsed === 'object';
    } catch {
      /* not JSON */
    }
  }
  let hashInput = text;
  if (isJson) {
    try {
      hashInput = canonicalJson(parsed);
    } catch {
      hashInput = text;
    }
  }
  const jsonKeys = isJson ? collectJsonKeys(parsed) : [];
  const wanted = new Map((cfg.sensitive_keys ?? []).map((k) => [normKey(k), k]));
  const sensitive = new Set();
  for (const path of jsonKeys) {
    const hit = wanted.get(normKey(path));
    if (hit) sensitive.add(hit);
  }
  const patterns = cfg.deny_patterns ?? [];
  const denyRe = patterns.length ? new RegExp(patterns.map((p) => `(?:${p})`).join('|'), 'i') : null;
  const err = isJson && !Array.isArray(parsed) ? parsed.error : undefined;
  const topError = err !== undefined && err !== null && err !== false && err !== '';
  const bodyLen = Buffer.byteLength(text, 'utf8');
  return {
    status,
    body_len: bodyLen,
    json_keys: jsonKeys,
    body_sha256: createHash('sha256').update(hashInput, 'utf8').digest('hex'),
    denied_hint: Boolean(topError || (denyRe && bodyLen <= DENY_SCAN_MAX && denyRe.test(text))),
    sensitive_keys: [...sensitive].sort(),
  };
}

const isInt = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;

/** Validates the lab config before ANY traffic. Returns a clear error string, or null. */
export function checkConfig(cfg) {
  if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) return 'config must be a JSON object';
  const base = parseHttpUrl(cfg.base_url);
  if (!base) return 'base_url must be a plain http(s) URL (no userinfo, no fragment)';
  if (base.query !== '') return 'base_url must not contain a query string';
  if (!isLabHost(base.hostname)) return `base_url host ${base.hostname} is not a lab address (RFC1918, loopback, .local/.lab/.test)`;
  if (!Array.isArray(cfg.scope)) return 'scope must be a list';
  const scope = cfg.scope.map(normalizeScopeEntry).filter(Boolean);
  if (scope.length === 0) return 'scope is empty: refusing to send anything (fail-closed)';
  const outside = scope.find((s) => !isLabHost(s.replace(/:\d+$/, '')));
  if (outside) return `scope entry ${outside} is not a lab address; AuthDiff tests only your own os-lab targets`;
  if (!Array.isArray(cfg.roles) || cfg.roles.length < 1 || cfg.roles.length > 6) return 'roles must be a list of 1..6 names';
  if (!cfg.roles.every((r) => typeof r === 'string' && ROLE_RE.test(r) && r !== 'constructor')) return 'role names look like user_a';
  if (new Set(cfg.roles).size !== cfg.roles.length) return 'roles must be unique';
  if (cfg.admin_roles !== undefined && !(Array.isArray(cfg.admin_roles) && cfg.admin_roles.every((r) => cfg.roles.includes(r)))) {
    return 'admin_roles must list configured roles';
  }
  if (cfg.delay_ms !== undefined && !isInt(cfg.delay_ms, 100, 10_000)) return 'delay_ms must be 100..10000';
  if (cfg.max_requests !== undefined && !isInt(cfg.max_requests, 1, MAX_RECORDS)) return `max_requests must be 1..${MAX_RECORDS}`;
  if (cfg.timeout_ms !== undefined && !isInt(cfg.timeout_ms, 1000, 30_000)) return 'timeout_ms must be 1000..30000';
  const sk = cfg.sensitive_keys ?? [];
  if (!Array.isArray(sk) || !sk.every((k) => typeof k === 'string' && k.length > 0 && k.length <= 64)) return 'sensitive_keys must be names of 1..64 chars';
  if (!Array.isArray(cfg.deny_patterns ?? [])) return 'deny_patterns must be a list';
  if (!Array.isArray(cfg.requests) || cfg.requests.length === 0) return 'requests must be a non-empty list';
  const ids = new Set();
  for (const r of cfg.requests) {
    if (!r || typeof r !== 'object') return 'every request must be an object';
    if (typeof r.req !== 'string' || !REQ_ID_RE.test(r.req) || ids.has(r.req)) return 'request ids must be unique letters/digits/_.-';
    ids.add(r.req);
    if (typeof r.path !== 'string' || !r.path.startsWith('/')) return `request ${r.req}: path must start with /`;
    if (typeof r.path_template !== 'string' || !r.path_template.startsWith('/')) return `request ${r.req}: path_template is required (e.g. /rest/basket/{id})`;
    const method = (r.method ?? 'GET').toUpperCase();
    if (!ALLOWED_METHODS.includes(method)) return `request ${r.req}: method ${method} is not supported`;
    if (r.owner !== undefined && r.owner !== null && !cfg.roles.includes(r.owner)) return `request ${r.req}: owner must be a configured role`;
    if ([r.public, r.admin_only, r.self, r.owner != null].filter(Boolean).length > 1) return `request ${r.req}: at most one of owner, admin_only, public, self`;
    const url = parseHttpUrl(`${cfg.base_url.replace(/\/+$/, '')}${r.path}`);
    if (!url) return `request ${r.req}: URL is not valid`;
    if (!isHostInScope(url.host, scope)) return `request ${r.req}: host ${url.host} is OUT OF SCOPE`;
  }
  return null;
}

/** Expands requests × roles (+ GET probes) into the ordered list of calls. Nothing is sent here. */
export function buildPlan(cfg, { allowDestructive = false } = {}) {
  const base = cfg.base_url.replace(/\/+$/, '');
  const plan = [];
  for (const r of cfg.requests) {
    const method = (r.method ?? 'GET').toUpperCase();
    if (!SAFE_METHODS.has(method) && !allowDestructive) {
      throw new Error(`request ${r.req}: ${method} is refused without --allow-destructive (lab only)`);
    }
    const flags = {
      path_template: r.path_template, owner: r.owner ?? null,
      admin_only: Boolean(r.admin_only), public: Boolean(r.public), self: Boolean(r.self),
    };
    const url = `${base}${r.path}`;
    for (const role of cfg.roles) {
      plan.push({ req: r.req, method, url, role, headers: {}, ...flags });
      if (method !== 'GET' || !cfg.verb_probe) continue;
      plan.push({ req: `${r.req}:head`, method: 'HEAD', url, role, headers: {}, ...flags });
      plan.push({ req: `${r.req}:options`, method: 'OPTIONS', url, role, headers: {}, ...flags });
      // A server without override support treats this as a real POST, so it is opt-in and destructive.
      if (cfg.override_probe && allowDestructive) {
        plan.push({ req: `${r.req}:override`, method: 'POST', url, role, headers: { 'X-HTTP-Method-Override': 'GET' }, ...flags });
      }
    }
  }
  const max = Math.min(cfg.max_requests ?? MAX_RECORDS, MAX_RECORDS);
  if (plan.length > max) throw new Error(`plan has ${plan.length} calls, more than max_requests (${max})`);
  return plan;
}

/** The exact string the bot verifies: `${ts}.${nonce}.${adminId}.${sha256(body)}`. */
export function signBatch(body, key, adminId, ts = Math.floor(Date.now() / 1000), nonce = randomBytes(16).toString('hex')) {
  if (!/^[0-9]{1,20}$/.test(String(adminId))) throw new Error('AUTHDIFF_ADMIN_ID must be a numeric Telegram id');
  if (!/^[a-f0-9]{32}$/.test(nonce)) throw new Error('nonce must be 32 hex chars');
  const bodyHash = createHash('sha256').update(body, 'utf8').digest('hex');
  const signature = createHmac('sha256', key).update(`${ts}.${nonce}.${adminId}.${bodyHash}`).digest('hex');
  return {
    'Content-Type': 'application/json',
    'X-AuthDiff-Admin': String(adminId),
    'X-AuthDiff-Timestamp': String(ts),
    'X-AuthDiff-Nonce': nonce,
    'X-AuthDiff-Signature': signature,
  };
}

/** Reads at most 2 MiB. Returns the decoded text of exactly the bytes kept, and whether it was cut. */
export async function readCapped(res) {
  if (!res.body) return { text: '', truncated: false };
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(Buffer.from(value));
    total += value.byteLength;
    if (total > MAX_READ_BYTES) {
      truncated = true;
      await reader.cancel().catch(() => {});
      break;
    }
  }
  const buf = Buffer.concat(chunks).subarray(0, MAX_READ_BYTES);
  return { text: buf.toString('utf8'), truncated };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Runs the plan against the lab target. Every call is re-checked against the scope right before it is sent. */
export async function runPlan(cfg, plan, tokens, fetchImpl = fetch) {
  const scope = (cfg.scope ?? []).map(normalizeScopeEntry).filter(Boolean);
  if (scope.length === 0) throw new Error('scope is empty: refusing to send anything (fail-closed)');
  const records = [];
  for (const call of plan) {
    const target = parseHttpUrl(call.url);
    if (!target || !isHostInScope(target.host, scope)) throw new Error(`refusing out-of-scope call ${call.req}`);
    const headers = { Accept: 'application/json', ...call.headers };
    const token = tokens.get(call.role);
    if (token) headers.Authorization = `Bearer ${token}`;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), cfg.timeout_ms ?? 8000);
    let status = 0;
    let body = { text: '', truncated: false };
    try {
      const res = await fetchImpl(call.url, { method: call.method, headers, redirect: 'manual', signal: ctrl.signal });
      status = res.status;
      if (call.method !== 'HEAD') body = await readCapped(res);
    } catch {
      status = 0;
    } finally {
      clearTimeout(timer);
    }
    records.push({
      req: call.req, method: call.method, url: call.url, path_template: call.path_template, owner: call.owner,
      admin_only: call.admin_only, public: call.public, self: call.self, role: call.role,
      ...summarizeBody(body.text, status, cfg, body.truncated),
    });
    await sleep(cfg.delay_ms ?? 300);
  }
  return {
    version: 1,
    agent: AGENT_VERSION,
    label: cfg.label ?? 'os-lab run',
    roles: cfg.roles,
    admin_roles: cfg.admin_roles ?? (cfg.roles.includes('admin') ? ['admin'] : []),
    created_at: new Date().toISOString(),
    records,
  };
}

// ── HAR import ─────────────────────────────────────────────────────────────────────────────────────────────

/** Static files, translation bundles included (`/assets/i18n/en.json`), are not API endpoints. */
const STATIC_RE = /(\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|html?|json)$|\/(assets|static)\/)/i;
const ID_SEGMENT_RE = /^(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24,64})$/i;
export const HAR_MAX_REQUESTS = 40;

/** `/rest/basket/6` → `/rest/basket/{id}`: numbers, UUIDs and long hex ids become `{id}`. */
export function templateOf(pathname) {
  return pathname.split('/').map((s) => (ID_SEGMENT_RE.test(s) ? '{id}' : s)).join('/');
}

/**
 * Turns a browser HAR export into a draft lab config. Only the request line is used: same-origin, lab-host,
 * GET requests that answered JSON. Headers, cookies, tokens, query values and bodies in the HAR are never copied.
 * The draft has no owner/admin_only/public labels: those are the tester's decision (see `todo`).
 */
export function harToConfig(har, { roles = ['anon', 'user_a', 'user_b', 'admin'], label = 'har import' } = {}) {
  const entries = har?.log?.entries;
  if (!Array.isArray(entries)) throw new Error('not a HAR file (log.entries missing)');
  let origin = null;
  const seen = new Map();
  for (const e of entries) {
    const method = String(e?.request?.method ?? '').toUpperCase();
    const raw = String(e?.request?.url ?? '');
    const url = parseHttpUrl(raw);
    if (method !== 'GET' || !url || !isLabHost(url.hostname)) continue;
    const mime = String(e?.response?.content?.mimeType ?? '');
    if (!/json/i.test(mime) || STATIC_RE.test(url.path)) continue;
    // the query string is dropped on purpose: its values may hold ids or tokens
    const o = `${/^https:/i.test(raw) ? 'https' : 'http'}://${url.host}`;
    origin ??= o;
    if (o !== origin) continue; // one target per config
    const template = templateOf(url.path);
    const list = seen.get(template) ?? [];
    if (list.length >= 2) continue; // two objects per template are enough to compare owners
    if (!list.includes(url.path)) list.push(url.path);
    seen.set(template, list);
  }
  if (!origin) throw new Error('no same-origin JSON GET request to a lab address in this HAR');
  const requests = [];
  const todo = [];
  for (const [template, paths] of seen) {
    for (const [i, path] of paths.entries()) {
      if (requests.length >= HAR_MAX_REQUESTS) break;
      const base = template.replace(/[{}]/g, '').split('/').filter(Boolean).slice(-2).join('-').replace(/[^A-Za-z0-9_.-]/g, '') || 'root';
      let req = paths.length > 1 ? `${base}-${i + 1}` : base;
      if (requests.some((r) => r.req === req)) req = `${req}-${requests.length}`;
      requests.push({ req, path, path_template: template });
      if (template.includes('{id}')) todo.push(`${req}: object id in the path, set "owner" to the role that owns ${path}`);
    }
  }
  const host = origin.replace(/^https?:\/\//, '');
  return {
    config: {
      label, base_url: origin, scope: [host], roles, admin_roles: roles.includes('admin') ? ['admin'] : [],
      delay_ms: 300, max_requests: 300, timeout_ms: 8000, verb_probe: true,
      sensitive_keys: ['role', 'isAdmin', 'password', 'passwordHash', 'token', 'totpSecret', 'email', 'phone', 'address'],
      deny_patterns: ['unauthori[sz]ed', 'forbidden', 'access denied', 'not allowed'],
      requests,
    },
    todo,
  };
}

export function parseArgs(argv) {
  const args = { config: null, plan: false, send: false, out: null, allowDestructive: false, har: null };
  const value = (i, flag) => {
    const v = argv[i];
    if (v === undefined || v.startsWith('--')) throw new Error(`${flag} needs a value`);
    return v;
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--config') args.config = value(++i, a);
    else if (a === '--out') args.out = value(++i, a);
    else if (a === '--plan' || a === '--dry-run') args.plan = true;
    else if (a === '--send') args.send = true;
    else if (a === '--allow-destructive') args.allowDestructive = true;
    else if (a === '--from-har') args.har = value(++i, a);
    else throw new Error(`unknown argument ${a}`);
  }
  if (!args.config) throw new Error(args.har ? 'missing --config <file> (where to write the draft)' : 'missing --config <file>');
  if (args.har && (args.send || args.plan || args.out)) throw new Error('--from-har only writes a draft config; run it again with --plan afterwards');
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.har) {
    const target = resolve(args.config);
    if (existsSync(target)) throw new Error(`${args.config} already exists: choose a new file name for the draft`);
    const { config, todo } = harToConfig(JSON.parse(readFileSync(resolve(args.har), 'utf8')));
    const problem = checkConfig(config);
    if (problem) throw new Error(`draft refused: ${problem}`);
    writeFileSync(target, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
    console.log(`draft config with ${config.requests.length} requests written to ${args.config} (no header, cookie or token was copied)`);
    for (const t of todo) console.log(`  TODO ${t}`);
    console.log('Label admin-only and public requests too, then check it with --plan.');
    return;
  }
  const cfgPath = resolve(args.config);
  const cfg = JSON.parse(readFileSync(cfgPath, 'utf8'));
  const problem = checkConfig(cfg);
  if (problem) throw new Error(problem);
  if (args.allowDestructive) console.warn('WARNING: --allow-destructive is on. Use it only against your own lab VM.');
  const plan = buildPlan(cfg, { allowDestructive: args.allowDestructive });

  if (args.plan) {
    for (const p of plan) console.log(`${p.role.padEnd(10)} ${p.method.padEnd(7)} ${p.url}  (${p.req})`);
    console.log(`${plan.length} calls planned. Nothing was sent.`);
    return;
  }

  const envPath = resolve(dirname(cfgPath), '.env');
  const env = { ...(existsSync(envPath) ? parseEnv(readFileSync(envPath, 'utf8')) : {}), ...process.env };
  const tokens = new Map();
  for (const role of cfg.roles) {
    if (role === 'anon') continue;
    const name = `AUTHDIFF_TOKEN_${role.toUpperCase()}`;
    if (!env[name]) throw new Error(`missing ${name} in .env (role ${role})`);
    tokens.set(role, env[name]);
  }

  console.log(`AuthDiff agent: ${plan.length} calls to the lab target ${parseHttpUrl(cfg.base_url).host}`);
  const batch = await runPlan(cfg, plan, tokens);
  const body = JSON.stringify(batch);
  const check = validateRawBatch(body, cfg.scope);
  if (!check.ok) throw new Error(`batch refused locally (${check.code}): ${check.message}`);

  if (args.out) {
    writeFileSync(resolve(args.out), body, { mode: 0o600 });
    console.log(`batch written to ${args.out} (${Buffer.byteLength(body)} bytes)`);
  }
  if (args.send) {
    const url = parseHttpUrl(env.AUTHDIFF_INGEST_URL ?? '');
    if (!url || !env.AUTHDIFF_INGEST_URL.startsWith('https://')) throw new Error('AUTHDIFF_INGEST_URL must be an https:// URL');
    if (!env.AUTHDIFF_AGENT_KEY || !env.AUTHDIFF_ADMIN_ID) throw new Error('--send needs AUTHDIFF_AGENT_KEY and AUTHDIFF_ADMIN_ID');
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 15_000);
    try {
      const res = await fetch(env.AUTHDIFF_INGEST_URL, {
        method: 'POST', headers: signBatch(body, env.AUTHDIFF_AGENT_KEY, env.AUTHDIFF_ADMIN_ID), body,
        redirect: 'manual', signal: ctrl.signal,
      });
      console.log(`bot answered HTTP ${res.status}`);
      if (!res.ok) process.exitCode = 1;
    } finally {
      clearTimeout(timer);
    }
  }
  if (!args.out && !args.send) console.log('Nothing saved or sent: add --out <file> or --send.');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    console.error(`authdiff-agent: ${e.message}`);
    process.exit(1);
  });
}

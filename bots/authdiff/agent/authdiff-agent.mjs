#!/usr/bin/env node
/**
 * AuthDiff local agent — runs ONLY inside your own os-lab VM, against your own lab target.
 *
 * It replays a declared request list once per role, keeps only a privacy-safe summary of every answer
 * (status, length, JSON key names, SHA-256 of the canonical body, a "denied" hint, sensitive key NAMES),
 * validates the batch with the bot's own validator, signs it with HMAC-SHA256 and sends it to the bot.
 * Bodies, values and tokens never leave the VM.
 *
 *   node authdiff-agent.mjs --config lab.config.json [--dry-run] [--out run.json] [--send] [--allow-destructive]
 *
 * Zero dependencies: Node 18+ built-ins only.
 */
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isHostInScope, normalizeScopeEntry, parseHttpUrl, validateParsedBatch } from '../tgcloud/tgcloud/lib/batch.js';

export const AGENT_VERSION = 'authdiff-agent/1.0';
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const MAX_KEY_DEPTH = 6;
const MAX_KEYS = 200;
const MAX_READ_BYTES = 2 * 1024 * 1024;
const ROLE_RE = /^[a-z][a-z0-9_]{0,15}$/;

/** Minimal `.env` reader: KEY=VALUE lines, `#` comments, optional quotes. Never prints values. */
export function parseEnv(text) {
  const out = {};
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (!m || line.trimStart().startsWith('#')) continue;
    out[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
  }
  return out;
}

/** JSON with object keys sorted at every level, so the same data always hashes the same. */
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

/** Dotted key paths, arrays as `[]`, depth ≤ 6, at most 200, sorted. Only NAMES, never values. */
export function collectJsonKeys(value) {
  const keys = new Set();
  const walk = (v, prefix, depth) => {
    if (depth > MAX_KEY_DEPTH || keys.size >= MAX_KEYS) return;
    if (Array.isArray(v)) {
      for (const item of v) walk(item, `${prefix}[]`, depth + 1);
    } else if (v && typeof v === 'object') {
      for (const k of Object.keys(v)) {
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

/** Reduces one HTTP answer to the summary the bot is allowed to see. */
export function summarizeBody(text, status, cfg) {
  let parsed;
  let isJson = false;
  try {
    parsed = JSON.parse(text);
    isJson = parsed !== null && typeof parsed === 'object';
  } catch {
    /* not JSON */
  }
  const jsonKeys = isJson ? collectJsonKeys(parsed) : [];
  const hashInput = isJson ? canonicalJson(parsed) : text;
  const wanted = new Map((cfg.sensitive_keys ?? []).map((k) => [normKey(k), k]));
  const sensitive = new Set();
  for (const path of jsonKeys) {
    const hit = wanted.get(normKey(path));
    if (hit) sensitive.add(hit);
  }
  const denyRe = (cfg.deny_patterns ?? []).length ? new RegExp(cfg.deny_patterns.join('|'), 'i') : null;
  const topError = isJson && !Array.isArray(parsed) && Object.prototype.hasOwnProperty.call(parsed, 'error');
  return {
    status,
    body_len: Buffer.byteLength(text, 'utf8'),
    json_keys: jsonKeys,
    body_sha256: createHash('sha256').update(hashInput, 'utf8').digest('hex'),
    denied_hint: Boolean(topError || (denyRe && denyRe.test(text))),
    sensitive_keys: [...sensitive].sort(),
  };
}

/** Validates the lab config and returns a clear error string, or null. */
export function checkConfig(cfg) {
  if (!cfg || typeof cfg !== 'object') return 'config must be a JSON object';
  const base = parseHttpUrl(cfg.base_url);
  if (!base) return 'base_url must be a plain http(s) URL (no userinfo, no fragment)';
  const scope = (cfg.scope ?? []).map(normalizeScopeEntry).filter(Boolean);
  if (scope.length === 0) return 'scope is empty: refusing to send anything (fail-closed)';
  if (!Array.isArray(cfg.roles) || cfg.roles.length < 1 || cfg.roles.length > 6 || !cfg.roles.every((r) => ROLE_RE.test(r))) {
    return 'roles must be 1..6 names like user_a';
  }
  if (!Array.isArray(cfg.requests) || cfg.requests.length === 0) return 'requests must be a non-empty list';
  for (const r of cfg.requests) {
    if (typeof r.path !== 'string' || !r.path.startsWith('/')) return `request ${r.req}: path must start with /`;
    const url = parseHttpUrl(`${cfg.base_url.replace(/\/+$/, '')}${r.path}`);
    if (!url) return `request ${r.req}: URL is not valid`;
    if (!isHostInScope(url.host, scope)) return `request ${r.req}: host ${url.host} is OUT OF SCOPE`;
  }
  return null;
}

/** Expands requests × roles (+ GET probes) into the ordered list of calls the agent will make. */
export function buildPlan(cfg, { allowDestructive = false } = {}) {
  const base = cfg.base_url.replace(/\/+$/, '');
  const plan = [];
  for (const r of cfg.requests) {
    const method = (r.method ?? 'GET').toUpperCase();
    if (!SAFE_METHODS.has(method) && !allowDestructive) {
      throw new Error(`request ${r.req}: ${method} is refused without --allow-destructive (lab only)`);
    }
    const flags = {
      path_template: r.path_template ?? r.path,
      owner: r.owner ?? null,
      admin_only: Boolean(r.admin_only),
      public: Boolean(r.public),
      self: Boolean(r.self),
    };
    const url = `${base}${r.path}`;
    for (const role of cfg.roles) {
      plan.push({ req: r.req, method, url, role, headers: {}, ...flags });
      if (method === 'GET' && cfg.verb_probe) {
        plan.push({ req: `${r.req}:head`, method: 'HEAD', url, role, headers: {}, ...flags });
        plan.push({ req: `${r.req}:options`, method: 'OPTIONS', url, role, headers: {}, ...flags });
        plan.push({ req: `${r.req}:override`, method: 'POST', url, role, headers: { 'X-HTTP-Method-Override': 'GET' }, ...flags });
      }
    }
  }
  const max = cfg.max_requests ?? 300;
  if (plan.length > max) throw new Error(`plan has ${plan.length} calls, more than max_requests (${max})`);
  return plan;
}

/** The exact string the bot verifies: `${ts}.${nonce}.${adminId}.${sha256(body)}`. */
export function signBatch(body, key, adminId, ts = Math.floor(Date.now() / 1000), nonce = randomBytes(16).toString('hex')) {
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

async function readCapped(res) {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_READ_BYTES) {
      await reader.cancel().catch(() => {});
      break;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Runs the plan against the lab target and returns the batch (no network call outside `cfg.scope`). */
export async function runPlan(cfg, plan, tokens, fetchImpl = fetch) {
  const records = [];
  for (const call of plan) {
    const headers = { Accept: 'application/json', ...call.headers };
    const token = tokens[call.role];
    if (token) headers.Authorization = `Bearer ${token}`;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), cfg.timeout_ms ?? 8000);
    let status = 0;
    let text = '';
    try {
      const res = await fetchImpl(call.url, { method: call.method, headers, redirect: 'manual', signal: ctrl.signal });
      status = res.status;
      text = call.method === 'HEAD' ? '' : await readCapped(res);
    } catch {
      status = 0;
    } finally {
      clearTimeout(timer);
    }
    records.push({
      req: call.req, method: call.method, url: call.url, path_template: call.path_template, owner: call.owner,
      admin_only: call.admin_only, public: call.public, self: call.self, role: call.role,
      ...summarizeBody(text, status, cfg),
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

function parseArgs(argv) {
  const args = { config: null, dryRun: false, send: false, out: null, allowDestructive: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--config') args.config = argv[++i];
    else if (a === '--out') args.out = argv[++i];
    else if (a === '--dry-run') args.dryRun = true;
    else if (a === '--send') args.send = true;
    else if (a === '--allow-destructive') args.allowDestructive = true;
    else throw new Error(`unknown argument ${a}`);
  }
  if (!args.config) throw new Error('missing --config <file>');
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cfgPath = resolve(args.config);
  const cfg = JSON.parse(readFileSync(cfgPath, 'utf8'));
  const problem = checkConfig(cfg);
  if (problem) throw new Error(problem);

  const envPath = resolve(dirname(cfgPath), '.env');
  const env = { ...(existsSync(envPath) ? parseEnv(readFileSync(envPath, 'utf8')) : {}), ...process.env };
  const tokens = {};
  for (const role of cfg.roles) {
    if (role === 'anon') continue;
    const value = env[`AUTHDIFF_TOKEN_${role.toUpperCase()}`];
    if (!value) throw new Error(`missing AUTHDIFF_TOKEN_${role.toUpperCase()} in .env (role ${role})`);
    tokens[role] = value;
  }

  if (args.allowDestructive) console.warn('WARNING: --allow-destructive is on. Use it only against your own lab VM.');
  const plan = buildPlan(cfg, { allowDestructive: args.allowDestructive });
  console.log(`AuthDiff agent: ${plan.length} calls to ${new Set(plan.map((p) => parseHttpUrl(p.url).host)).size} in-scope host(s)`);

  const batch = await runPlan(cfg, plan, tokens);
  const check = validateParsedBatch(batch, cfg.scope);
  if (!check.ok) throw new Error(`batch refused locally (${check.code}): ${check.message}`);
  const body = JSON.stringify(batch);

  if (args.dryRun) console.log(JSON.stringify(batch, null, 2));
  if (args.out) {
    writeFileSync(resolve(args.out), body);
    console.log(`batch written to ${args.out} (${Buffer.byteLength(body)} bytes)`);
  }
  if (args.send) {
    const url = env.AUTHDIFF_INGEST_URL;
    const key = env.AUTHDIFF_AGENT_KEY;
    const adminId = env.AUTHDIFF_ADMIN_ID;
    if (!url || !key || !adminId) throw new Error('--send needs AUTHDIFF_INGEST_URL, AUTHDIFF_AGENT_KEY and AUTHDIFF_ADMIN_ID');
    const res = await fetch(url, { method: 'POST', headers: signBatch(body, key, adminId), body });
    console.log(`bot answered ${res.status}: ${(await res.text()).slice(0, 300)}`);
    if (!res.ok) process.exitCode = 1;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    console.error(`authdiff-agent: ${e.message}`);
    process.exit(1);
  });
}

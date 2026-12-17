#!/usr/bin/env node
// SkillWall pre-install gate (plain Node 18+, no dependencies).
//
//   node skillwall-install.mjs <file> <target-folder> [--lock <lockfile>]
//   node skillwall-install.mjs --verify [<lockfile>]
//
// Sends the file to POST <SKILLWALL_URL>/m/skillwall/inspect with "Authorization: Bearer <SKILLWALL_API_KEY>"
// and writes exactly the scanned bytes into <target-folder> only when SkillWall allows it:
//   ALLOW -> write         WARN -> show findings, ask "install anyway?"          BLOCK (403) -> refuse
// Fail-closed: a network error, timeout, 401, 429, 5xx or an unreadable answer never writes the file.
// The URL and the key come only from environment variables; nothing secret is written in this file.

import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { basename, extname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { pathToFileURL } from 'node:url';

export const MAX_BYTES = 64 * 1024;
const TIMEOUT_MS = 15_000;

// exit codes
export const EXIT = { INSTALLED: 0, REFUSED: 1, ERROR: 2, USAGE: 64 };

/** https only, except a local dev server; the key must never travel in clear text. */
export function gateUrl(base) {
  let u;
  try {
    u = new URL(String(base ?? '').trim());
  } catch {
    return null;
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(local && u.protocol === 'http:')) return null;
  return new URL('/m/skillwall/inspect', u.origin).href;
}

export function kindOf(file) {
  return extname(file).toLowerCase() === '.json' ? 'mcp' : 'skill';
}

function where(f) {
  if (f.line > 0) return `line ${f.line}`;
  return f.where ?? 'file';
}

export function formatFindings(findings) {
  if (!Array.isArray(findings) || findings.length === 0) return ['  (no findings)'];
  return findings.map((f) => `  - ${f.code} (${where(f)}): ${f.detail ?? ''}`);
}

async function askYesNo(question) {
  if (!process.stdin.isTTY) return false; // nobody to answer: stay closed
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const a = (await rl.question(question)).trim().toLowerCase();
    return ['y', 'yes', 'e', 'evet'].includes(a);
  } finally {
    rl.close();
  }
}

/** Parses CLI args into `{ verify, lockFile, positional }`. */
function parseArgs(argv) {
  let verify = false;
  let lockFile = null;
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--verify') {
      verify = true;
    } else if (a === '--lock') {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) return { error: 'Missing path after --lock.' };
      lockFile = next;
      i += 1;
    } else if (a.startsWith('--lock=')) {
      lockFile = a.slice('--lock='.length);
      if (!lockFile) return { error: 'Missing path after --lock=.' };
    } else if (a.startsWith('--')) {
      return { error: `Unknown flag: ${a}` };
    } else {
      positional.push(a);
    }
  }
  return { verify, lockFile, positional };
}

/**
 * Verifies installed skill/MCP files against SHA-256 digests saved in a lockfile (Rug Pull detection).
 * @returns {Promise<number>} an EXIT code
 */
export async function verifyLock(lockPath = '.skillwall-lock.json', deps = {}) {
  const {
    read = (p) => readFile(p),
    log = (s) => console.log(s),
    error = (s) => console.error(s),
  } = deps;

  let raw;
  try {
    raw = await read(lockPath);
  } catch (e) {
    error(`Cannot read lockfile ${lockPath}: ${e?.code ?? e?.message ?? e}`);
    return EXIT.ERROR;
  }

  let data;
  try {
    const text = Buffer.isBuffer(raw) ? raw.toString('utf8') : Buffer.from(raw).toString('utf8');
    data = JSON.parse(text);
  } catch {
    error(`Invalid JSON in lockfile ${lockPath}.`);
    return EXIT.ERROR;
  }
  if (!data || typeof data !== 'object' || !data.files || typeof data.files !== 'object' || Array.isArray(data.files)) {
    error(`Malformed lockfile ${lockPath}: expected { files: { ... } }.`);
    return EXIT.ERROR;
  }

  const entries = Object.entries(data.files);
  if (entries.length === 0) {
    log(`Lockfile ${lockPath} has 0 files.`);
    return EXIT.INSTALLED;
  }

  let failures = 0;
  for (const [filePath, meta] of entries) {
    const expected = typeof meta?.sha256 === 'string' ? meta.sha256.toLowerCase() : '';
    let bytes;
    try {
      const r = await read(filePath);
      bytes = Buffer.isBuffer(r) ? r : Buffer.from(r);
    } catch {
      error(`MISSING  ${filePath}`);
      failures += 1;
      continue;
    }
    const actual = createHash('sha256').update(bytes).digest('hex');
    if (actual === expected) {
      log(`OK  ${filePath}  ${actual.slice(0, 12)}`);
    } else {
      error(`MODIFIED (Rug Pull!)  ${filePath}  expected ${expected.slice(0, 12) || '?'} got ${actual.slice(0, 12)}`);
      failures += 1;
    }
  }
  return failures === 0 ? EXIT.INSTALLED : EXIT.REFUSED;
}

/**
 * The whole gate, with every side effect injectable so tests need no network or disk.
 * @returns {Promise<number>} an EXIT code
 */
export async function run(argv, deps = {}) {
  const {
    env = process.env,
    fetch: doFetch = globalThis.fetch,
    read = (p) => readFile(p),
    readLock = (p) => readFile(p, 'utf8'),
    writeLock = (p, text) => writeFile(p, text, 'utf8'),
    install = async (bytes, name, dir) => {
      await mkdir(dir, { recursive: true });
      const dest = join(dir, name);
      await writeFile(dest, bytes);
      return dest;
    },
    ask = askYesNo,
    log = (s) => console.log(s),
    error = (s) => console.error(s),
  } = deps;

  const parsed = parseArgs(argv);
  if (parsed.error) {
    error(parsed.error);
    return EXIT.USAGE;
  }
  if (parsed.verify) {
    const lockPath = parsed.positional[0] || '.skillwall-lock.json';
    return verifyLock(lockPath, { read, log, error });
  }

  const [file, target] = parsed.positional;
  if (!file || !target) {
    error('Usage: node skillwall-install.mjs <file> <target-folder> [--lock <lockfile>]');
    return EXIT.USAGE;
  }
  const url = gateUrl(env.SKILLWALL_URL);
  const key = String(env.SKILLWALL_API_KEY ?? '').trim();
  if (!url) {
    error('SKILLWALL_URL is missing or not https (example: https://<your-worker>.workers.dev). Nothing installed.');
    return EXIT.ERROR;
  }
  if (!key) {
    error('SKILLWALL_API_KEY is missing. Nothing installed.');
    return EXIT.ERROR;
  }

  let raw;
  try {
    raw = await read(file);
  } catch (e) {
    error(`Cannot read ${file}: ${e?.code ?? e?.message ?? e}. Nothing installed.`);
    return EXIT.ERROR;
  }
  const bytes = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
  if (bytes.length > MAX_BYTES) {
    error(`${file} is larger than ${MAX_BYTES / 1024} KB; SkillWall would refuse it. Nothing installed.`);
    return EXIT.REFUSED;
  }

  let content;
  try {
    // ignoreBOM keeps a leading BOM, so the scanned text matches the written bytes exactly.
    content = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    error(`${file} is not valid UTF-8. Nothing installed.`);
    return EXIT.REFUSED;
  }

  const sha256 = createHash('sha256').update(bytes).digest('hex');
  const name = basename(file);

  let res;
  try {
    res = await doFetch(url, {
      method: 'POST',
      headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
      body: JSON.stringify({ name, kind: kindOf(file), content }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (e) {
    error(`SkillWall unreachable (${e?.name ?? 'error'}). Fail-closed: nothing installed.`);
    return EXIT.ERROR;
  }

  let body = null;
  try {
    body = await res.json();
  } catch {
    /* handled below */
  }

  if (res.status === 401) {
    error('SkillWall rejected the API key (401). Fail-closed: nothing installed.');
    return EXIT.ERROR;
  }
  if (res.status === 429) {
    error('SkillWall rate limit reached (429). Try again in a minute. Nothing installed.');
    return EXIT.ERROR;
  }
  if (res.status === 400 || res.status === 413) {
    error(`SkillWall refused the file (${res.status} ${body?.title ?? ''}). Nothing installed.`);
    return EXIT.REFUSED;
  }

  const decision = body?.decision;
  const ok = (res.status === 200 && (decision === 'ALLOW' || decision === 'WARN')) || (res.status === 403 && decision === 'BLOCK');
  if (!ok) {
    error(`Unexpected answer from SkillWall (HTTP ${res.status}). Fail-closed: nothing installed.`);
    return EXIT.ERROR;
  }

  const head = `SkillWall: ${decision}  risk ${body.riskScore ?? '?'}  ${name}  sha256 ${sha256.slice(0, 12)}  (#${body.id ?? '-'})`;
  if (decision === 'BLOCK') {
    error(head);
    for (const l of formatFindings(body.findings)) error(l);
    error('BLOCKED: the file was NOT installed.');
    return EXIT.REFUSED;
  }
  log(head);
  if (decision === 'WARN') {
    for (const l of formatFindings(body.findings)) log(l);
    if (!(await ask('Install anyway? (y/N) '))) {
      log('Not installed.');
      return EXIT.REFUSED;
    }
  }

  try {
    const dest = await install(bytes, name, target);
    log(`Installed: ${dest} (sha256 ${sha256})`);
    if (parsed.lockFile) {
      let lock = { version: 1, files: {} };
      try {
        const prev = await readLock(parsed.lockFile);
        const obj = JSON.parse(prev);
        if (obj && typeof obj === 'object' && obj.files && typeof obj.files === 'object') {
          lock = { version: 1, files: { ...obj.files } };
        }
      } catch (e) {
        if (e?.code !== 'ENOENT') throw e;
      }
      const key = String(dest).replace(/\\/g, '/');
      lock.files[key] = { sha256, name, kind: kindOf(file), installedAt: new Date().toISOString() };
      await writeLock(parsed.lockFile, JSON.stringify(lock, null, 2) + '\n');
      log(`Lock updated: ${parsed.lockFile}`);
    }
    return EXIT.INSTALLED;
  } catch (e) {
    error(`Write failed: ${e?.code ?? e?.message ?? e}`);
    return EXIT.ERROR;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = await run(process.argv.slice(2));
}

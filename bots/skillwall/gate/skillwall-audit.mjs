#!/usr/bin/env node
// SkillWall zero-config directory & repo auditor (plain Node 18+, no network or keys needed).
//
//   node bots/skillwall/gate/skillwall-audit.mjs [directory] [--strict | --monitor] [--json]
//
// Recursively scans every guarded skill, agent rule file, and MCP config inside [directory]
// using the shared SkillWall scanner and exits non-zero if any file receives BLOCK.

import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { DEFAULT_POLICY, inspect, POLICY_PRESETS } from '../tgcloud/tgcloud/lib/scanner.js';
import { isGuarded } from './skillwall-hook.mjs';
import { kindOf, MAX_BYTES } from './skillwall-install.mjs';

export const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.wrangler',
  '.tgcloud',
  '.local-setup',
  'dist',
  'build',
  'fixtures',
]);

/** Recursively collects guarded skill/MCP/agent-rule files under `rootDir`. */
export async function discoverFiles(rootDir, maxDepth = 10) {
  const found = [];
  async function walk(dir, depth) {
    if (depth > maxDepth) return;
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        await walk(join(dir, entry.name), depth + 1);
      } else if (entry.isFile()) {
        const full = join(dir, entry.name);
        if (isGuarded(full)) found.push(full);
      }
    }
  }
  await walk(resolve(rootDir), 0);
  return found.sort();
}

/** Audits every discovered skill/MCP file in `rootDir` against the chosen policy preset. */
export async function auditDirectory(rootDir, opts = {}) {
  const {
    preset = 'balanced',
    read = (p) => readFile(p),
    discover = discoverFiles,
  } = opts;
  const absRoot = resolve(rootDir);
  const policy = { ...DEFAULT_POLICY, ...(POLICY_PRESETS[preset] || {}) };
  const files = await discover(absRoot);

  const results = [];
  let allow = 0;
  let warn = 0;
  let block = 0;
  let errors = 0;

  for (const file of files) {
    const rel = relative(absRoot, file).replace(/\\/g, '/') || file;
    let raw;
    try {
      raw = await read(file);
    } catch (e) {
      errors += 1;
      results.push({ file, rel, ok: false, error: `READ_ERROR: ${e?.code ?? e?.message ?? e}` });
      continue;
    }
    const bytes = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    if (bytes.length > MAX_BYTES) {
      errors += 1;
      results.push({ file, rel, ok: false, error: 'TOO_LARGE' });
      continue;
    }
    let content;
    try {
      content = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch {
      errors += 1;
      results.push({ file, rel, ok: false, error: 'INVALID_UTF8' });
      continue;
    }
    if (content.trim() === '') {
      allow += 1;
      results.push({ file, rel, ok: true, decision: 'ALLOW', riskScore: 0, findingCodes: [] });
      continue;
    }
    const r = inspect({ name: rel, kind: kindOf(file), content }, policy);
    if (!r.ok) {
      errors += 1;
      results.push({ file, rel, ok: false, error: r.error });
      continue;
    }
    if (r.decision === 'ALLOW') allow += 1;
    else if (r.decision === 'WARN') warn += 1;
    else block += 1;
    results.push({
      file,
      rel,
      ok: true,
      decision: r.decision,
      riskScore: r.riskScore,
      findingCodes: r.findingCodes,
    });
  }

  return {
    rootDir: absRoot,
    preset,
    total: results.length,
    allow,
    warn,
    block,
    errors,
    results,
  };
}

/** CLI entrypoint for the SkillWall directory auditor. */
export async function runAudit(argv = [], deps = {}) {
  const {
    log = (s) => console.log(s),
    error = (s) => console.error(s),
    statPath = (p) => stat(p),
    ...auditOpts
  } = deps;

  let dir = '.';
  let hasDir = false;
  let preset = 'balanced';
  let jsonOut = false;

  for (const arg of argv) {
    if (arg === '--strict') {
      if (preset === 'monitor') {
        error('Cannot combine --strict and --monitor.');
        return 2;
      }
      preset = 'strict';
    } else if (arg === '--monitor') {
      if (preset === 'strict') {
        error('Cannot combine --strict and --monitor.');
        return 2;
      }
      preset = 'monitor';
    } else if (arg === '--json') {
      jsonOut = true;
    } else if (arg.startsWith('--')) {
      error(`Unknown flag: ${arg}`);
      return 2;
    } else if (!hasDir) {
      dir = arg;
      hasDir = true;
    } else {
      error('Usage: node skillwall-audit.mjs [directory] [--strict | --monitor] [--json]');
      return 2;
    }
  }

  try {
    const info = await statPath(resolve(dir));
    if (!info.isDirectory()) {
      error(`Not a directory: ${dir}`);
      return 2;
    }
  } catch (e) {
    error(`Cannot open ${dir}: ${e?.code ?? e?.message ?? e}`);
    return 2;
  }

  const report = await auditDirectory(dir, { ...auditOpts, preset });
  if (jsonOut) {
    log(JSON.stringify(report, null, 2));
  } else {
    log(`SkillWall Audit (${report.preset}) — ${report.total} guarded file(s) in ${report.rootDir}`);
    for (const item of report.results) {
      if (!item.ok) {
        log(`  ERROR  ${item.rel}  (${item.error})`);
      } else {
        const codes = item.findingCodes.length ? `  [${item.findingCodes.join(', ')}]` : '';
        log(`  ${item.decision.padEnd(5)}  risk ${String(item.riskScore).padStart(3)}  ${item.rel}${codes}`);
      }
    }
    log(`Summary: ${report.allow} ALLOW, ${report.warn} WARN, ${report.block} BLOCK, ${report.errors} ERROR`);
  }

  return report.block === 0 && report.errors === 0 ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = await runAudit(process.argv.slice(2));
}

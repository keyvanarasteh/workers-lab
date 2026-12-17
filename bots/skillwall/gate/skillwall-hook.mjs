#!/usr/bin/env node
// SkillWall Claude Code PreToolUse hook (plain Node 18+, no dependencies).
//
// Claude Code runs it before Write, Edit and MultiEdit. When the target is a skill or MCP file
// (SKILL.md, any .md inside a "skills" folder, or .mcp.json), it works out the file's content
// AFTER the change and asks POST <SKILLWALL_URL>/m/skillwall/inspect first:
//   ALLOW -> exit 0 (the write goes on)
//   WARN  -> exit 0 with permissionDecision "ask" (Claude Code asks the user)
//   BLOCK -> exit 2 (the write is stopped; the reason goes back to the agent)
// Fail-closed: missing settings, a network error, timeout, 401, 429, 5xx, an unreadable answer,
// or an edit whose result cannot be worked out all stop the write.
// Messages carry only finding codes and line numbers, never text from the file.
// The URL and the key come only from environment variables, as in skillwall-install.mjs.

import { readFile } from 'node:fs/promises';
import { basename, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { MAX_BYTES, gateUrl, kindOf } from './skillwall-install.mjs';

const TIMEOUT_MS = 15_000;
export const HOOK_EXIT = { PASS: 0, BLOCK: 2 };

const GUARDED_FILES = new Set([
  'skill.md',
  '.mcp.json',
  'claude.md',
  'agents.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
  'copilot-instructions.md',
]);

/** Is this path a file SkillWall should see before it is written? */
export function isGuarded(filePath) {
  if (typeof filePath !== 'string' || filePath === '') return false;
  const parts = filePath.replace(/\\/g, '/').split('/');
  const name = (parts[parts.length - 1] || '').toLowerCase();
  if (GUARDED_FILES.has(name)) return true;
  const dirs = parts.slice(0, -1).map((p) => p.toLowerCase());
  if ((name === 'settings.json' || name === 'settings.local.json') && dirs.includes('.claude')) return true;
  return name.endsWith('.md') && dirs.includes('skills');
}

/** Replace text literally (no "$&" style patterns), like Claude Code's Edit tool. */
function applyEdit(text, edit) {
  const oldS = typeof edit?.old_string === 'string' ? edit.old_string : null;
  const newS = typeof edit?.new_string === 'string' ? edit.new_string : null;
  if (oldS === null || newS === null) return null;
  if (oldS === '') return text === '' ? newS : null; // only creating an empty/new file
  if (edit.replace_all === true) {
    return text.includes(oldS) ? text.split(oldS).join(newS) : null;
  }
  const at = text.indexOf(oldS);
  if (at < 0 || text.indexOf(oldS, at + oldS.length) >= 0) return null; // missing or not unique
  return text.slice(0, at) + newS + text.slice(at + oldS.length);
}

/**
 * The content the file will have after the tool runs, or null when it cannot be worked out.
 * @param {string} tool  tool_name from Claude Code
 * @param {object} input tool_input from Claude Code
 * @param {(p: string) => Promise<string>} read current file content ('' when the file does not exist)
 */
export async function contentAfter(tool, input, read) {
  if (tool === 'Write') return typeof input.content === 'string' ? input.content : null;
  if (tool !== 'Edit' && tool !== 'MultiEdit') return null;
  let text;
  try {
    text = await read(input.file_path);
  } catch {
    return null;
  }
  const edits = tool === 'Edit' ? [input] : Array.isArray(input.edits) ? input.edits : null;
  if (!edits || edits.length === 0) return null;
  for (const e of edits) {
    text = applyEdit(text, e);
    if (text === null) return null;
  }
  return text;
}

function codesOf(body) {
  const list = Array.isArray(body?.findings) ? body.findings : [];
  const seen = [];
  for (const f of list) {
    if (typeof f?.code !== 'string') continue;
    const at = Number.isInteger(f.line) && f.line > 0 ? `${f.code}@${f.line}` : f.code;
    if (!seen.includes(at)) seen.push(at);
    if (seen.length >= 10) break;
  }
  return seen.length ? seen.join(', ') : 'no details';
}

async function readCurrent(p) {
  try {
    return await readFile(p, 'utf8');
  } catch (e) {
    if (e && e.code === 'ENOENT') return '';
    throw e;
  }
}

/**
 * The whole hook as a pure-ish function: every side effect is injectable.
 * @param {string} raw the JSON Claude Code sends on stdin
 * @returns {Promise<{ exit: number, stdout?: string, stderr?: string }>}
 */
export async function runHook(raw, deps = {}) {
  const { env = process.env, fetch: doFetch = globalThis.fetch, read = readCurrent } = deps;
  const stop = (why) => ({ exit: HOOK_EXIT.BLOCK, stderr: `SkillWall: ${why}` });

  let event;
  try {
    event = JSON.parse(raw);
  } catch {
    return { exit: HOOK_EXIT.PASS }; // not a hook event we understand; nothing to guard
  }
  const tool = event?.tool_name;
  const input = event?.tool_input && typeof event.tool_input === 'object' ? event.tool_input : {};
  if (!isGuarded(input.file_path)) return { exit: HOOK_EXIT.PASS };

  const name = basename(String(input.file_path).replace(/\\/g, '/'));
  const content = await contentAfter(tool, input, read);
  if (content === null) return stop(`could not work out the new content of ${name}; write stopped (fail-closed).`);
  if (content.trim() === '') return { exit: HOOK_EXIT.PASS }; // an empty file carries nothing to scan
  if (Buffer.byteLength(content, 'utf8') > MAX_BYTES) {
    return stop(`${name} would be larger than ${MAX_BYTES / 1024} KB; SkillWall refuses it. Write stopped.`);
  }

  const url = gateUrl(env.SKILLWALL_URL);
  const key = String(env.SKILLWALL_API_KEY ?? '').trim();
  if (!url || !key) {
    return stop('SKILLWALL_URL (https) and SKILLWALL_API_KEY must be set for this hook. Write stopped (fail-closed).');
  }

  let res;
  let body = null;
  try {
    res = await doFetch(url, {
      method: 'POST',
      headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
      body: JSON.stringify({ name, kind: kindOf(name), content }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (e) {
    return stop(`gate unreachable (${e?.name ?? 'error'}). Write stopped (fail-closed).`);
  }
  try {
    body = await res.json();
  } catch {
    /* checked below */
  }

  const decision = body?.decision;
  if (res.status === 403 && decision === 'BLOCK') {
    return stop(`BLOCK risk ${body.riskScore ?? '?'} for ${name} (${codesOf(body)}). Do not retry with the same content.`);
  }
  if (res.status === 400 || res.status === 413) return stop(`refused ${name} (HTTP ${res.status}). Write stopped.`);
  if (res.status !== 200 || (decision !== 'ALLOW' && decision !== 'WARN')) {
    return stop(`unexpected answer (HTTP ${res.status}). Write stopped (fail-closed).`);
  }
  if (decision === 'WARN') {
    const out = {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'ask',
        permissionDecisionReason: `SkillWall WARN risk ${body.riskScore ?? '?'} for ${name} (${codesOf(body)})`,
      },
    };
    return { exit: HOOK_EXIT.PASS, stdout: JSON.stringify(out) };
  }
  return { exit: HOOK_EXIT.PASS };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  let raw = '';
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) raw += chunk;
  let r;
  try {
    r = await runHook(raw);
  } catch {
    r = { exit: HOOK_EXIT.BLOCK, stderr: 'SkillWall: hook error. Write stopped (fail-closed).' };
  }
  if (r.stdout) process.stdout.write(`${r.stdout}\n`);
  if (r.stderr) process.stderr.write(`${r.stderr}\n`);
  process.exitCode = r.exit;
}

#!/usr/bin/env node
/**
 * Enforces PR path boundaries:
 * - Student bot/reservation PRs cannot touch protected engine, lab, schema, or CI paths.
 * - Reservation PRs (`reserve:` title or touching reservations/) should touch only one reservation file
 *   (unless paired with its own bots/<slug>/ submission).
 * - Bot PRs should touch at most one bots/<slug>/ directory.
 */
import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);

const MAINTAINERS = new Set(['keyvanarasteh']);

function getFlag(name) {
  const idx = args.indexOf(name);
  return idx !== -1 ? args[idx + 1] : undefined;
}

const allowMaintainer =
  args.includes('--allow-maintainer') ||
  MAINTAINERS.has((process.env.PR_AUTHOR ?? '').toLowerCase());

// Dependabot may change workflow and package files; a PR author cannot take that login.
const isDependabot = (process.env.PR_AUTHOR ?? '') === 'dependabot[bot]';
const DEPENDABOT_PATHS = /^\.github\/workflows\/|(^|\/)package(-lock)?\.json$/;

const prTitle = getFlag('--title') ?? process.env.PR_TITLE ?? '';

function getChangedFiles() {
  const explicit = getFlag('--files') ?? process.env.CHANGED_FILES;
  if (explicit) {
    return explicit
      .split(/[\s,]+/)
      .map((s) => s.trim().replace(/\\/g, '/'))
      .filter(Boolean);
  }
  const base = getFlag('--base') ?? process.env.BASE_SHA;
  const head = getFlag('--head') ?? process.env.HEAD_SHA ?? 'HEAD';
  if (base) {
    const out = execFileSync('git', ['diff', '--name-only', `${base}...${head}`], {
      cwd: root,
      encoding: 'utf8',
    });
    return out.split(/\r?\n/).filter(Boolean);
  }
  return [];
}

const PROTECTED_PREFIXES = [
  'workers-engine/',
  'workers-engine-tgcloud/',
  'lab/',
  'reference/',
  'scripts/',
  'schema/',
  '.github/',
];
const PROTECTED_FILES = new Set([
  'package.json',
  'package-lock.json',
  'tsconfig.json',
  'tsconfig.base.json',
  'PLAN.md',
  'AGENTS.md',
  'CLAUDE.md',
]);

function isProtected(file) {
  if (PROTECTED_FILES.has(file)) return true;
  return PROTECTED_PREFIXES.some((p) => file.startsWith(p));
}

const files = getChangedFiles();
if (files.length === 0) {
  console.log('engine-guard: no changed files to check');
  process.exit(0);
}

const protectedHits = files.filter(isProtected);
const botSlugs = new Set();
const reservationFiles = [];

for (const file of files) {
  const botMatch = /^bots\/([^/]+)\//.exec(file);
  if (botMatch) {
    if (botMatch[1] === '_template') {
      protectedHits.push(file);
    } else {
      botSlugs.add(botMatch[1]);
    }
  }
  if (/^reservations\/[^_].*\.json$/.test(file)) {
    reservationFiles.push(file);
  }
}

const errors = [];

if (protectedHits.length > 0) {
  if (botSlugs.size > 0 || reservationFiles.length > 0) {
    errors.push(
      `PR mixes student files (${[...botSlugs, ...reservationFiles].join(', ')}) with protected paths (${protectedHits.join(', ')}). Submit engine/infra changes in a separate PR.`
    );
  } else if (!allowMaintainer && !(isDependabot && protectedHits.every((f) => DEPENDABOT_PATHS.test(f)))) {
    errors.push(
      `Protected paths modified without maintainer approval: ${protectedHits.join(', ')}. Open a separate engine/docs PR for CODEOWNERS review.`
    );
  }
}

if (botSlugs.size > 1 && !allowMaintainer) {
  errors.push(`A bot PR may only modify one bots/<slug>/ directory (found: ${[...botSlugs].join(', ')}).`);
}

if (prTitle.toLowerCase().startsWith('reserve:') && botSlugs.size > 0) {
  errors.push('A "reserve:" PR must only add/update reservations/<ID>.json, not bot code.');
}

if (reservationFiles.length > 1 && !allowMaintainer) {
  errors.push(`A PR may only modify one reservation file (found: ${reservationFiles.join(', ')}).`);
}

if (errors.length > 0) {
  console.error('engine-guard: failed:');
  for (const err of errors) console.error(`  - ${err}`);
  process.exit(1);
}

console.log(`engine-guard: ok (${files.length} file(s) checked)`);

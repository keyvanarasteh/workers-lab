#!/usr/bin/env node
/**
 * Unit test runner across all workspaces.
 * Bundles `*.test.ts` with esbuild into `$TMPDIR/workers-lab-tests`
 * (or `.wrangler/tests` when `TMPDIR` is unset), and runs all `*.test.{ts,mjs}` via `node --test`.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, rmSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const outBase = process.env.TMPDIR
  ? join(process.env.TMPDIR, 'workers-lab-tests')
  : join(root, '.wrangler', 'tests');

function findTestDirs() {
  const dirs = [];
  const candidates = [
    join(root, 'scripts'),
    join(root, 'workers-engine'),
    join(root, 'workers-engine-tgcloud'),
    join(root, 'lab', 'hub', 'workers'),
    join(root, 'lab', 'hub', 'tgcloud'),
  ];
  for (const parent of ['reference', 'bots']) {
    const p = join(root, parent);
    if (!existsSync(p)) continue;
    for (const entry of readdirSync(p, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name.startsWith('.')) continue;
      if (parent === 'bots') {
        candidates.push(join(p, entry.name, 'workers'), join(p, entry.name, 'tgcloud'));
      } else {
        candidates.push(join(p, entry.name));
      }
    }
  }
  for (const ws of candidates) {
    const t = join(ws, 'tests');
    if (existsSync(t)) dirs.push(t);
  }
  return dirs;
}

const tsFiles = [];
const mjsFiles = [];
for (const dir of findTestDirs()) {
  for (const name of readdirSync(dir)) {
    if (name.endsWith('.test.ts')) tsFiles.push(join(dir, name));
    else if (name.endsWith('.test.mjs')) mjsFiles.push(join(dir, name));
  }
}

if (tsFiles.length === 0 && mjsFiles.length === 0) {
  console.log('No test files found.');
  process.exit(0);
}

rmSync(outBase, { recursive: true, force: true });
mkdirSync(outBase, { recursive: true });

const run = (cmd, args) => spawnSync(cmd, args, { cwd: root, stdio: 'inherit' }).status ?? 1;
const esbuildBin = join(root, 'node_modules', '.bin', 'esbuild');

const built = [];
for (const file of tsFiles) {
  const rel = relative(root, file).replace(/\.ts$/, '.mjs');
  const outfile = join(outBase, rel);
  mkdirSync(dirname(outfile), { recursive: true });
  const status = run(esbuildBin, [
    file,
    '--bundle',
    '--platform=node',
    '--format=esm',
    `--outfile=${outfile}`,
    '--log-level=warning',
  ]);
  if (status !== 0) process.exit(status);
  built.push(outfile);
}

process.exit(run(process.execPath, ['--test', ...built, ...mjsFiles]));

#!/usr/bin/env node
/**
 * Builds catalog.json from bots/<slug>/bot.json and reservations/<ID>.json. The file is not committed:
 * the Catalog workflow publishes it to the `catalog` branch.
 * Pass --check to verify catalog.json is up to date without writing.
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const checkOnly = process.argv.includes('--check');
const outPath = join(root, 'catalog.json');

const bots = [];
const botsDir = join(root, 'bots');
if (existsSync(botsDir)) {
  for (const entry of readdirSync(botsDir, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name.startsWith('_') || entry.name.startsWith('.')) continue;
    const manifestPath = join(botsDir, entry.name, 'bot.json');
    if (!existsSync(manifestPath)) continue;
    const m = JSON.parse(readFileSync(manifestPath, 'utf8'));
    bots.push({
      id: m.id,
      slug: m.slug,
      name: m.name,
      course: m.course,
      author: m.author,
      summary: m.summary,
      platforms: m.platforms,
      features: m.features,
      commands: m.commands,
      ...(m.videoUrl ? { videoUrl: m.videoUrl } : {}),
    });
  }
}
bots.sort((a, b) => a.id.localeCompare(b.id));

const reservations = [];
const resDir = join(root, 'reservations');
if (existsSync(resDir)) {
  for (const entry of readdirSync(resDir, { withFileTypes: true })) {
    if (!entry.isFile() || entry.name.startsWith('_') || !entry.name.endsWith('.json')) continue;
    const r = JSON.parse(readFileSync(join(resDir, entry.name), 'utf8'));
    reservations.push({
      id: r.id,
      github: r.github,
      status: r.status,
      date: r.date,
      ...(r.course ? { course: r.course } : {}),
      ...(r.slug ? { slug: r.slug } : {}),
    });
  }
}
reservations.sort((a, b) => a.id.localeCompare(b.id));

const nextJson = JSON.stringify({ bots, reservations }, null, 2) + '\n';

if (checkOnly) {
  const current = existsSync(outPath) ? readFileSync(outPath, 'utf8') : '';
  if (current !== nextJson) {
    console.error('catalog: catalog.json is out of date. Run `npm run catalog` and commit the result.');
    process.exit(1);
  }
  console.log(`catalog: up to date (${bots.length} bot(s), ${reservations.length} reservation(s))`);
  process.exit(0);
}

writeFileSync(outPath, nextJson, 'utf8');
console.log(`catalog: wrote catalog.json (${bots.length} bot(s), ${reservations.length} reservation(s))`);

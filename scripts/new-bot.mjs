#!/usr/bin/env node
/**
 * Scaffolds a new bot under bots/<slug>/ with both workers/ and tgcloud/ halves,
 * bot.json, and README.md.
 *
 * Usage:
 *   npm run new-bot -- <slug> [--id WRK-03] [--course BGT207] [--name "Bot Name"] [--github user]
 */
import { cpSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);

function getFlag(name, fallback) {
  const idx = args.indexOf(name);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : fallback;
}

const slug = args.find((a) => !a.startsWith('--'));
if (!slug || !/^[a-z0-9][a-z0-9-]{1,40}$/.test(slug)) {
  console.error('Usage: npm run new-bot -- <slug> [--id WRK-03] [--course BGT207|MYO062|community] [--name "Title"] [--github handle]');
  console.error('Slug must be 2..41 chars of lowercase letters, digits, and hyphens.');
  process.exit(1);
}

const targetDir = join(root, 'bots', slug);
if (existsSync(targetDir)) {
  console.error(`bots/${slug} already exists.`);
  process.exit(1);
}

const taskId = getFlag('--id', 'WRK-01');
const course = getFlag('--course', 'BGT207');
const title = getFlag('--name', slug.split('-').map((w) => w[0].toUpperCase() + w.slice(1)).join(' '));
const github = getFlag('--github', 'your-github-handle');
const snake = slug.replace(/-/g, '_');

mkdirSync(targetDir, { recursive: true });
cpSync(join(root, 'bots', '_template', 'workers'), join(targetDir, 'workers'), { recursive: true });
cpSync(join(root, 'bots', '_template', 'tgcloud'), join(targetDir, 'tgcloud'), { recursive: true });

// Update package.json names and wrangler/tgcloud config names
for (const [relPath, from, to] of [
  ['workers/package.json', '@workers-lab/bot-template-workers', `@workers-lab/${slug}-workers`],
  ['tgcloud/package.json', '@workers-lab/bot-template-tgcloud', `@workers-lab/${slug}-tgcloud`],
  ['workers/wrangler.jsonc', 'workers-lab-template', `workers-lab-${slug}`],
]) {
  const p = join(targetDir, relPath);
  if (existsSync(p)) {
    writeFileSync(p, readFileSync(p, 'utf8').replaceAll(from, to), 'utf8');
  }
}

const tplSql = join(targetDir, 'workers', 'migrations', '0100_template.sql');
if (existsSync(tplSql)) {
  renameSync(tplSql, join(targetDir, 'workers', 'migrations', `0100_${snake}.sql`));
}

const botJson = {
  id: taskId,
  slug,
  name: title,
  course,
  author: {
    name: 'Your Name',
    github,
  },
  summary: 'Short one-sentence description of what your bot does.',
  platforms: ['workers', 'tgcloud'],
  features: ['kv', 'cron', 'callbacks'],
  commands: ['ping'],
  dataStored: [
    `${snake}_items table (chat_id, created_at) — cleared by /forget`,
  ],
};

writeFileSync(join(targetDir, 'bot.json'), JSON.stringify(botJson, null, 2) + '\n', 'utf8');

const readme = `# ${title} (\`${taskId}\`)

- **Course:** ${course}
- **Platforms:** Cloudflare Workers (\`workers/\`) + Telegram Serverless (\`tgcloud/\`)

## Problem

Describe the problem this bot solves and who uses it.

## Architecture

\`\`\`mermaid
flowchart LR
  TG[Telegram] --> W[Workers / tgcloud]
  W --> DB[(D1 / schema.js)]
\`\`\`

## Data Stored

List every table and KV key stored, and confirm \`/forget\` deletes user data.

## Threat Model

- Webhook secret verification and rate limiting via engine middleware.
- Input validation and \`isPublicTarget\` / allow-list checks.

## Run & Deploy

\`\`\`bash
# Workers
cd bots/${slug}/workers
cp .dev.vars.example .dev.vars
npm run dev

# tgcloud
cd bots/${slug}/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID] }'
\`\`\`

## Limits

Document known limits, quotas, and scope boundaries.
`;

writeFileSync(join(targetDir, 'README.md'), readme, 'utf8');

console.log(`Created bots/${slug}/ (workers + tgcloud).`);
console.log('Next steps:');
console.log(`  1. Edit bots/${slug}/bot.json and bots/${slug}/README.md`);
console.log(`  2. Run \`npm run check\` and \`npm run validate\``);

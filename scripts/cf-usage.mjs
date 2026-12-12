#!/usr/bin/env node
/**
 * Prints today's Cloudflare usage against the free plan limits. Run by hand; nothing schedules it.
 *
 *   CF_ACCOUNT_ID=… CF_ANALYTICS_TOKEN=… npm run usage            (add `-- --json` for JSON)
 *
 * The token needs Account Analytics: Read. Zero Trust seats also need read access to Access users.
 * Exit code: 0 ok or only unknowns, 1 a warning, 2 critical, 3 nothing could be read.
 */
import { collectUsage, worst } from './lib/cf-usage.mjs';

const { CF_ACCOUNT_ID: accountId, CF_ANALYTICS_TOKEN: token } = process.env;
if (!accountId || !token) {
  console.error('Set CF_ACCOUNT_ID and CF_ANALYTICS_TOKEN (Account Analytics: Read).');
  process.exit(3);
}
const report = await collectUsage({ accountId, token });
const state = worst(report);

if (process.argv.includes('--json')) console.log(JSON.stringify(report, null, 2));
else {
  const size = (n, unit) => (n == null ? '?' : unit === 'bytes' ? `${(n / 1e6).toFixed(1)} MB` : n.toLocaleString('en-US', { maximumFractionDigits: 2 }));
  console.log(`Cloudflare free plan usage, ${report.day} UTC\n`);
  for (const m of report.metrics) {
    const pct = m.used == null ? '' : `${((m.used / m.limit) * 100).toFixed(1)}%`;
    console.log(`${m.level.toUpperCase().padEnd(8)} ${m.label.padEnd(30)} ${`${size(m.used, m.unit)} / ${size(m.limit, m.unit)}`.padEnd(28)} ${pct.padStart(6)}  ${m.note ?? ''}`);
  }
  console.log('\nWorkers (CPU p99, limit 10 ms)');
  for (const w of report.workers) {
    console.log(`${w.level.toUpperCase().padEnd(8)} ${w.name.padEnd(30)} ${String(w.requests).padStart(7)} req  ${w.cpuP99Ms.toFixed(1)} ms  errors ${w.errors}  stopped ${w.exceeded ?? '?'}`);
  }
}
if (report.metrics.every((m) => m.level === 'unknown')) process.exit(3);
process.exit(state === 'critical' ? 2 : state === 'warn' ? 1 : 0);

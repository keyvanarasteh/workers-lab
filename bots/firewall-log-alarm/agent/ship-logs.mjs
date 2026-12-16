#!/usr/bin/env node
/**
 * firewall-log-alarm sensor: reads UFW / pfSense log lines and POSTs them, HMAC-signed, to the Worker.
 * No dependencies (Node 22+). The secret comes from the environment, never from a flag or a file in git.
 *
 *   export FLA_INGEST_SECRET=...            # same value as `wrangler secret put INGEST_SECRET`
 *   node ship-logs.mjs --url https://<worker>/m/firewall-log-alarm/ingest --sensor lab-fw --file /var/log/ufw.log --follow
 *   node ship-logs.mjs --url ... --sensor lab-fw --demo          # synthetic attack for the proof video
 *
 * Only lines that look like firewall decisions are sent; the Worker parses and validates them again.
 */
import { createHmac } from 'node:crypto';
import { closeSync, openSync, readSync, statSync } from 'node:fs';

const MAX_LINES = 500;
const MAX_BYTES = 60 * 1024;
const POLL_MS = 5_000;

const args = process.argv.slice(2);
const flag = (name) => args.includes(name);
const opt = (name, fallback) => {
  const i = args.indexOf(name);
  return i !== -1 && args[i + 1] ? args[i + 1] : fallback;
};

const url = opt('--url');
const sensor = opt('--sensor', 'lab-fw');
const secret = process.env.FLA_INGEST_SECRET ?? '';
if (!url || !/^(https:\/\/|http:\/\/(localhost|127\.0\.0\.1)[:/])/.test(url)) fail('--url https://<worker>/m/firewall-log-alarm/ingest is required');
if (!/^[a-z0-9][a-z0-9-]{0,31}$/.test(sensor)) fail('--sensor: lowercase letters, digits and hyphens');
if (secret.length < 32) fail('set FLA_INGEST_SECRET (at least 32 characters) in the environment');

function fail(msg) {
  console.error(`ship-logs: ${msg}`);
  process.exit(1);
}

const isFirewallLine = (l) => l.includes('[UFW ') || l.includes('filterlog');

async function send(lines) {
  const body = lines.join('\n');
  const ts = Math.floor(Date.now() / 1000);
  const sig = `sha256=${createHmac('sha256', secret).update(`${ts}.${sensor}.${body}`).digest('hex')}`;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'text/plain; charset=utf-8', 'x-fla-sensor': sensor, 'x-fla-timestamp': String(ts), 'x-fla-signature': sig },
    body,
  });
  const text = await res.text();
  console.log(`${new Date().toISOString()} sent ${lines.length} lines → ${res.status} ${text}`);
  if (res.status === 429) await new Promise((r) => setTimeout(r, 60_000));
}

/** Splits into batches the Worker accepts (500 lines, 60 KB). */
async function ship(lines) {
  let batch = [];
  let bytes = 0;
  for (const l of lines.filter(isFirewallLine)) {
    const n = Buffer.byteLength(l) + 1;
    if (batch.length && (batch.length >= MAX_LINES || bytes + n > MAX_BYTES)) {
      await send(batch);
      batch = [];
      bytes = 0;
    }
    batch.push(l);
    bytes += n;
  }
  if (batch.length) await send(batch);
}

function readFrom(file, offset) {
  const size = statSync(file).size;
  if (size < offset) offset = 0; // rotated
  if (size === offset) return { lines: [], offset };
  const fd = openSync(file, 'r');
  const buf = Buffer.alloc(size - offset);
  readSync(fd, buf, 0, buf.length, offset);
  closeSync(fd);
  const text = buf.toString('utf8');
  const end = text.lastIndexOf('\n') + 1; // keep a half-written last line for the next read
  return { lines: text.slice(0, end).split('\n').filter(Boolean), offset: offset + Buffer.byteLength(text.slice(0, end)) };
}

function demoLines() {
  const ufw = (src, dpt, action = 'BLOCK', dst = '10.0.0.5') =>
    `${new Date().toUTCString()} lab kernel: [UFW ${action}] IN=eth0 OUT= SRC=${src} DST=${dst} LEN=60 TTL=50 PROTO=TCP SPT=${40000 + Math.floor(Math.random() * 20000)} DPT=${dpt} SYN`;
  return [
    ...Array.from({ length: 30 }, () => ufw('203.0.113.66', 22)), // SSH brute force burst
    ...Array.from({ length: 8 }, (_, i) => ufw('198.51.100.23', [80, 443, 8080, 3306][i % 4])), // slow scan, under the threshold
    ufw('192.168.1.10', 1900, 'BLOCK', '239.255.255.250'), // SSDP noise
    ufw('192.168.1.10', 5353, 'BLOCK', '224.0.0.251'), // mDNS noise
    ufw('203.0.113.99', 3389, 'ALLOW'), // RDP allowed from the internet: exposure
  ];
}

if (flag('--demo')) {
  await ship(demoLines());
} else {
  const file = opt('--file');
  if (!file) fail('--file <path> or --demo is required');
  let { lines, offset } = readFrom(file, flag('--follow') ? statSync(file).size : 0);
  if (!flag('--follow')) {
    await ship(lines);
  } else {
    console.log(`following ${file} as sensor "${sensor}" (Ctrl+C to stop)`);
    for (;;) {
      await new Promise((r) => setTimeout(r, POLL_MS));
      ({ lines, offset } = readFrom(file, offset));
      if (lines.length) await ship(lines).catch((e) => console.error('send failed:', e.message));
    }
  }
}

/** The same parser as workers/parse.ts, in plain JavaScript for Telegram Serverless. Raw lines are never stored. */
import { inAnyCidr, parseIp, PRIVATE_CIDRS } from './ip.js';

export const SENSITIVE_PORTS = new Set([21, 22, 23, 25, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017]);
export const NOISE_PORTS = new Set([67, 68, 137, 138, 1900, 5353, 5355]);
const MULTICAST_CIDRS = ['224.0.0.0/4', '255.255.255.255/32', 'ff00::/8'];
export const MAX_LINE = 2048;
const PROTO = /^[a-z0-9-]{1,16}$/;
const UFW_TAG = /\[UFW (BLOCK|ALLOW|LIMIT BLOCK|AUDIT)\]/;

/** Built once, not per line: a 500-line batch would otherwise compile 2,500 patterns. No `g` flag, so no state. */
const UFW_FIELDS = {
  SRC: /(?:^|\s)SRC=(\S*)/, DST: /(?:^|\s)DST=(\S*)/, PROTO: /(?:^|\s)PROTO=(\S*)/,
  DPT: /(?:^|\s)DPT=(\S*)/, IN: /(?:^|\s)IN=(\S*)/,
};

const port = (s) => {
  const n = Number(s);
  return Number.isInteger(n) && n >= 0 && n <= 65535 ? n : 0;
};

function build(fmt, action, src, dst, proto, dport, iface) {
  if (!parseIp(src) || !parseIp(dst) || !PROTO.test(proto)) return null;
  return { fmt, action, src, dst, proto, dport, iface: String(iface).slice(0, 16).replace(/[^\w.-]/g, '') };
}

function parseUfw(line) {
  const tag = UFW_TAG.exec(line);
  if (!tag || tag[1] === 'AUDIT') return null;
  const field = (k) => UFW_FIELDS[k].exec(line)?.[1] ?? '';
  return build('ufw', tag[1] === 'ALLOW' ? 'allow' : 'block', field('SRC'), field('DST'), field('PROTO').toLowerCase(), port(field('DPT')), field('IN'));
}

function parsePfsense(line) {
  const m = /filterlog(?:\[\d+\])?:\s*(.+)$/.exec(line);
  if (!m) return null;
  const f = m[1].split(',');
  const action = f[6];
  if (action !== 'block' && action !== 'pass') return null;
  const v6 = f[8] === '6';
  if (!v6 && f[8] !== '4') return null;
  const [protoAt, srcAt] = v6 ? [12, 15] : [16, 18];
  const proto = (f[protoAt] ?? '').toLowerCase();
  const hasPorts = proto === 'tcp' || proto === 'udp';
  return build('pfsense', action === 'pass' ? 'allow' : 'block', f[srcAt] ?? '', f[srcAt + 1] ?? '', proto, hasPorts ? port(f[srcAt + 3]) : 0, f[4] ?? '');
}

export function parseLine(raw) {
  const line = String(raw ?? '').trim();
  if (!line || line.length > MAX_LINE) return null;
  return line.includes('[UFW ') ? parseUfw(line) : parsePfsense(line);
}

export function classify(e, trusted = []) {
  if (trusted.length && inAnyCidr(e.src, trusted)) return 'trusted';
  if (inAnyCidr(e.dst, MULTICAST_CIDRS) || NOISE_PORTS.has(e.dport)) return 'noise';
  return 'event';
}

export const isPublic = (ip) => !inAnyCidr(ip, PRIVATE_CIDRS);
export const isExposure = (e) => e.action === 'allow' && SENSITIVE_PORTS.has(e.dport) && isPublic(e.src);

export function parseBatch(text, trusted, maxLines) {
  const out = { events: [], noise: 0, trusted: 0, ignored: 0 };
  const lines = String(text ?? '').split(/\r?\n/).filter((l) => l.trim());
  for (const line of lines.slice(0, maxLines)) {
    const e = parseLine(line);
    if (!e) { out.ignored++; continue; }
    const v = classify(e, trusted);
    if (v === 'noise') out.noise++;
    else if (v === 'trusted') out.trusted++;
    else out.events.push(e);
  }
  out.ignored += Math.max(0, lines.length - maxLines);
  return out;
}

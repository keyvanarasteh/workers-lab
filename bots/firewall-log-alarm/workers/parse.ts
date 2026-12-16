import { inAnyCidr, parseIp, PRIVATE_CIDRS } from '@workers-lab/engine';

/** One firewall decision, parsed from a UFW (kernel) or pfSense (filterlog) line. Raw lines are never stored. */
export interface FwEvent {
  fmt: 'ufw' | 'pfsense';
  action: 'block' | 'allow';
  src: string;
  dst: string;
  proto: string;
  /** 0 when the protocol has no ports (ICMP) */
  dport: number;
  iface: string;
}

/** Ports whose exposure or brute forcing matters most: remote admin, file shares and databases. */
export const SENSITIVE_PORTS = new Set([21, 22, 23, 25, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017]);

/** Chatty LAN protocols (DHCP, NetBIOS, SSDP, mDNS, LLMNR) that every firewall blocks all day. */
export const NOISE_PORTS = new Set([67, 68, 137, 138, 1900, 5353, 5355]);

const MULTICAST_CIDRS = ['224.0.0.0/4', '255.255.255.255/32', 'ff00::/8'];

export const MAX_LINE = 2048;

const port = (s: string | undefined): number => {
  const n = Number(s);
  return Number.isInteger(n) && n >= 0 && n <= 65_535 ? n : 0;
};

const PROTO = /^[a-z0-9-]{1,16}$/;
const UFW_TAG = /\[UFW (BLOCK|ALLOW|LIMIT BLOCK|AUDIT)\]/;

/** Built once, not per line: a 500-line batch would otherwise compile 2,500 patterns. No `g` flag, so no state. */
const UFW_FIELDS = {
  SRC: /(?:^|\s)SRC=(\S*)/, DST: /(?:^|\s)DST=(\S*)/, PROTO: /(?:^|\s)PROTO=(\S*)/,
  DPT: /(?:^|\s)DPT=(\S*)/, IN: /(?:^|\s)IN=(\S*)/,
} as const;

/** `[UFW BLOCK] IN=eth0 OUT= ... SRC=203.0.113.7 DST=10.0.0.5 ... PROTO=TCP SPT=51515 DPT=22 ...` */
function parseUfw(line: string): FwEvent | null {
  const tag = UFW_TAG.exec(line);
  if (!tag) return null;
  if (tag[1] === 'AUDIT') return null;
  const field = (k: keyof typeof UFW_FIELDS) => UFW_FIELDS[k].exec(line)?.[1] ?? '';
  const proto = field('PROTO').toLowerCase();
  return build('ufw', tag[1] === 'ALLOW' ? 'allow' : 'block', field('SRC'), field('DST'), proto, port(field('DPT')), field('IN'));
}

/**
 * pfSense / OPNsense `filterlog` CSV. IPv4: action at 6, ip version at 8, proto at 16, src/dst at 18/19,
 * ports at 20/21. IPv6: proto at 12, src/dst at 15/16, ports at 17/18.
 */
function parsePfsense(line: string): FwEvent | null {
  const m = /filterlog(?:\[\d+\])?:\s*(.+)$/.exec(line);
  if (!m) return null;
  const f = m[1]!.split(',');
  const action = f[6];
  if (action !== 'block' && action !== 'pass') return null;
  const v6 = f[8] === '6';
  if (!v6 && f[8] !== '4') return null;
  const [protoAt, srcAt] = v6 ? [12, 15] : [16, 18];
  const proto = (f[protoAt] ?? '').toLowerCase();
  const hasPorts = proto === 'tcp' || proto === 'udp';
  return build('pfsense', action === 'pass' ? 'allow' : 'block', f[srcAt] ?? '', f[srcAt + 1] ?? '', proto,
    hasPorts ? port(f[srcAt + 3]) : 0, f[4] ?? '');
}

function build(fmt: FwEvent['fmt'], action: FwEvent['action'], src: string, dst: string, proto: string, dport: number, iface: string): FwEvent | null {
  // fail closed: anything that is not a real address or a plain protocol name is not an event
  if (!parseIp(src) || !parseIp(dst) || !PROTO.test(proto)) return null;
  return { fmt, action, src, dst, proto, dport, iface: iface.slice(0, 16).replace(/[^\w.-]/g, '') };
}

export function parseLine(raw: string): FwEvent | null {
  const line = raw.trim();
  if (!line || line.length > MAX_LINE) return null;
  return line.includes('[UFW ') ? parseUfw(line) : parsePfsense(line);
}

export type Verdict = 'event' | 'noise' | 'trusted';

/** Noise: broadcast/multicast and chatty LAN ports. Trusted: a source on the operator's own allow-list. */
export function classify(e: FwEvent, trusted: readonly string[]): Verdict {
  if (trusted.length && inAnyCidr(e.src, trusted)) return 'trusted';
  if (inAnyCidr(e.dst, MULTICAST_CIDRS) || NOISE_PORTS.has(e.dport)) return 'noise';
  return 'event';
}

export const isPublic = (ip: string) => !inAnyCidr(ip, PRIVATE_CIDRS);

/** An allowed connection from the internet to a remote-admin or database port: a hole in the policy. */
export const isExposure = (e: FwEvent) => e.action === 'allow' && SENSITIVE_PORTS.has(e.dport) && isPublic(e.src);

export interface Batch {
  events: FwEvent[];
  noise: number;
  trusted: number;
  ignored: number;
}

export function parseBatch(text: string, trusted: readonly string[], maxLines: number): Batch {
  const out: Batch = { events: [], noise: 0, trusted: 0, ignored: 0 };
  const lines = text.split(/\r?\n/).filter((l) => l.trim());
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

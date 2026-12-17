import { UserError } from './engine/validate.js';

const TRUST_LEVELS = new Set(['edge', 'dmz', 'internal', 'mgmt']);
const ACTIONS = new Set(['allow', 'deny', 'drop', 'reject']);
const VENDORS = new Set(['ufw', 'nftables', 'fortigate']);
const PROTOS = new Set(['tcp', 'udp', 'icmp', 'any']);
const SENSITIVE_PORTS = new Set([22, 23, 3389, 445, 3306, 5432, 6379, 27017, 9200]);
const WEAK_REASONS = new Set(['test', 'temp', 'tmp', 'ntp', 'fix', 'urgent', 'debug', 'ok', 'none', 'na', 'n/a']);

/** Pure-JS UTF-8 -> SHA-256 hex digest (Telegram Serverless has no Node crypto or TextEncoder). */
export function sha256Hex(asciiInput) {
  const bytes = [];
  const s = unescape(encodeURIComponent(String(asciiInput)));
  for (let i = 0; i < s.length; i++) bytes.push(s.charCodeAt(i));

  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const bitLen = bytes.length * 8;
  bytes.push(0x80);
  while ((bytes.length % 64) !== 56) bytes.push(0);
  bytes.push(0, 0, 0, 0, (bitLen >>> 24) & 0xff, (bitLen >>> 16) & 0xff, (bitLen >>> 8) & 0xff, bitLen & 0xff);

  const rotr = (n, x) => (x >>> n) | (x << (32 - n));
  const w = new Array(64);
  for (let i = 0; i < bytes.length; i += 64) {
    for (let t = 0; t < 16; t++) {
      w[t] = (bytes[i + t * 4] << 24) | (bytes[i + t * 4 + 1] << 16) | (bytes[i + t * 4 + 2] << 8) | bytes[i + t * 4 + 3];
    }
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(7, w[t - 15]) ^ rotr(18, w[t - 15]) ^ (w[t - 15] >>> 3);
      const s1 = rotr(17, w[t - 2]) ^ rotr(19, w[t - 2]) ^ (w[t - 2] >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let t = 0; t < 64; t++) {
      const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[t] + w[t]) | 0;
      const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + temp1) | 0;
      d = c; c = b; b = a; a = (temp1 + temp2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  return H.map((v) => (v >>> 0).toString(16).padStart(8, '0')).join('');
}

export function validateTrust(raw) {
  const t = String(raw ?? '').trim().toLowerCase();
  if (!TRUST_LEVELS.has(t)) throw new UserError('Trust level must be one of: edge, dmz, internal, mgmt.');
  return t;
}

export function validateZoneName(raw) {
  const name = String(raw ?? '').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9_-]{1,31}$/.test(name)) throw new UserError('Zone name must be 2–32 chars (a-z, 0-9, -, _).');
  return name;
}

export function validateCidr(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  if (!s) throw new UserError('CIDR cannot be empty.');
  if (s === 'any' || s === '*') return '0.0.0.0/0';
  if (s.includes(':')) {
    const [addr, prefixRaw] = s.split('/');
    if (!addr || !/^[0-9a-f:]+$/.test(addr) || addr.split(':').length > 8) throw new UserError(`Invalid IPv6 CIDR: ${s}`);
    const prefix = prefixRaw === undefined ? 128 : Number(prefixRaw);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) throw new UserError(`Invalid IPv6 prefix: ${s}`);
    return `${addr}/${prefix}`;
  }
  const [ip, prefixRaw] = s.split('/');
  const octets = (ip ?? '').split('.');
  if (octets.length !== 4 || octets.some((o) => !/^\d{1,3}$/.test(o) || Number(o) > 255)) throw new UserError(`Invalid IPv4 CIDR: ${s}`);
  const prefix = prefixRaw === undefined ? 32 : Number(prefixRaw);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) throw new UserError(`Invalid IPv4 prefix: ${s}`);
  return `${ip}/${prefix}`;
}

export function cidrPrefixLen(cidr) {
  const [, rawPrefix] = cidr.split('/');
  return { version: cidr.includes(':') ? 6 : 4, prefix: Number(rawPrefix ?? (cidr.includes(':') ? 128 : 32)) };
}

export function validatePortSpec(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  if (!s || s === 'any' || s === '*') return 'any';
  const parts = s.split(',').map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0 || parts.length > 10) throw new UserError('Port list must have 1–10 entries.');
  for (const part of parts) {
    if (part.includes('-')) {
      const [aStr, bStr, extra] = part.split('-');
      const a = Number(aStr);
      const b = Number(bStr);
      if (extra !== undefined || !Number.isInteger(a) || !Number.isInteger(b) || a < 1 || b > 65535 || a > b) {
        throw new UserError(`Invalid port range: ${part}`);
      }
    } else {
      const p = Number(part);
      if (!Number.isInteger(p) || p < 1 || p > 65535) throw new UserError(`Invalid port: ${part}`);
    }
  }
  return parts.join(',');
}

function parsePorts(portSpec) {
  if (portSpec === 'any') return { wildcard: true, ports: [] };
  const ports = [];
  for (const part of portSpec.split(',')) {
    if (part.includes('-')) {
      const [a, b] = part.split('-').map(Number);
      if (b - a >= 1000) return { wildcard: true, ports };
      for (let p = a; p <= b && ports.length < 256; p++) ports.push(p);
    } else {
      ports.push(Number(part));
    }
  }
  return { wildcard: false, ports };
}

function parseTtlHours(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  const s = String(raw).trim().toLowerCase();
  const m = /^(\d{1,4})\s*(h|hr|hrs|d)?$/.exec(s);
  if (!m) throw new UserError('TTL must be an integer in hours (1h–168h).');
  const val = Number(m[1]);
  const hours = m[2] === 'd' ? val * 24 : val;
  if (!Number.isInteger(hours) || hours < 1 || hours > 168) throw new UserError('TTL must be between 1 and 168 hours.');
  return hours;
}

function tokenizeKeyValue(raw) {
  const tokens = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur) { tokens.push(cur); cur = ''; }
    } else {
      cur += ch;
    }
  }
  if (quote) throw new UserError('Unterminated quote in rule specification.');
  if (cur) tokens.push(cur);
  const out = {};
  for (const tok of tokens) {
    const eq = tok.indexOf('=');
    if (eq > 0) out[tok.slice(0, eq).trim().toLowerCase()] = tok.slice(eq + 1).trim();
  }
  return out;
}

function parseUfwShorthand(raw) {
  const norm = raw.trim().replace(/\s+/g, ' ');
  const m = /^(?:ufw\s+)?(allow|deny|drop|reject)\s+(.+)$/i.exec(norm);
  if (!m) return null;
  const out = { action: m[1].toLowerCase(), vendor: 'ufw' };
  const rest = m[2];
  const fromM = /\bfrom\s+(\S+)/i.exec(rest);
  const toM = /\bto\s+(\S+)/i.exec(rest);
  const portM = /\bport\s+(\S+)/i.exec(rest);
  const protoM = /\bproto\s+(\S+)/i.exec(rest);
  const zinM = /\bzone_in=(\S+)/i.exec(rest);
  const zoutM = /\bzone_out=(\S+)/i.exec(rest);
  const ttlM = /\bttl=(\S+)/i.exec(rest);
  const reasonM = /\breason=(?:"([^"]+)"|'([^']+)'|(\S+))/i.exec(rest);
  if (fromM) out.src = fromM[1];
  if (toM) out.dst = toM[1];
  if (portM) out.port = portM[1];
  if (protoM) out.proto = protoM[1];
  if (zinM) out.zone_in = zinM[1];
  if (zoutM) out.zone_out = zoutM[1];
  if (ttlM) out.ttl = ttlM[1];
  if (reasonM) out.reason = reasonM[1] ?? reasonM[2] ?? reasonM[3] ?? '';
  return out;
}

export function parseRuleSpec(raw) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed || trimmed.length > 2000) throw new UserError('Rule specification must be 1–2000 characters.');
  let obj;
  if (trimmed.startsWith('{')) {
    let parsed;
    try { parsed = JSON.parse(trimmed); } catch { throw new UserError('Invalid JSON rule specification.'); }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new UserError('JSON rule must be an object.');
    obj = parsed;
  } else if (/^(?:ufw\s+)?(?:allow|deny|drop|reject)\b/i.test(trimmed)) {
    const ufw = parseUfwShorthand(trimmed);
    if (!ufw) throw new UserError('Invalid UFW rule shorthand.');
    obj = ufw;
  } else {
    const kv = tokenizeKeyValue(trimmed);
    if (Object.keys(kv).length >= 3) obj = kv;
    else throw new UserError('Use key=value, JSON, or UFW syntax.');
  }

  const vendor = String(obj.vendor ?? 'ufw').trim().toLowerCase();
  if (!VENDORS.has(vendor)) throw new UserError('Vendor must be one of: ufw, nftables, fortigate.');
  const action = String(obj.action ?? 'allow').trim().toLowerCase();
  if (!ACTIONS.has(action)) throw new UserError('Action must be one of: allow, deny, drop, reject.');
  const proto = String(obj.proto ?? 'tcp').trim().toLowerCase();
  if (!PROTOS.has(proto)) throw new UserError('Protocol must be one of: tcp, udp, icmp, any.');

  const srcCidr = validateCidr(String(obj.src ?? obj.src_cidr ?? ''));
  const dstCidr = validateCidr(String(obj.dst ?? obj.dst_cidr ?? '0.0.0.0/0'));
  const portSpec = proto === 'icmp' ? 'any' : validatePortSpec(String(obj.port ?? obj.port_spec ?? 'any'));
  const zoneIn = validateZoneName(String(obj.zone_in ?? obj.zoneIn ?? 'edge'));
  const zoneOut = validateZoneName(String(obj.zone_out ?? obj.zoneOut ?? 'dmz'));
  const wafRaw = obj.waf ?? obj.waf_protected ?? false;
  const wafProtected = wafRaw === true || String(wafRaw).toLowerCase() === 'true' || wafRaw === 1 || wafRaw === '1';
  const ttlHours = parseTtlHours(obj.ttl ?? obj.ttl_hours ?? obj.ttlHours);
  const reason = String(obj.reason ?? '').trim().slice(0, 240);

  return { vendor, action, srcCidr, dstCidr, proto, portSpec, zoneIn, zoneOut, wafProtected, ttlHours, reason };
}

export function canonicalRuleString(r) {
  return [r.vendor, r.action, r.srcCidr, r.dstCidr, r.proto, r.portSpec, r.zoneIn, r.zoneOut, r.wafProtected ? 'waf=1' : 'waf=0', r.ttlHours ?? 'no-ttl'].join('|');
}

export function evaluateRule(rule, zones, opts = {}) {
  const findings = [];
  const inZone = zones?.get(rule.zoneIn);
  const outZone = zones?.get(rule.zoneOut);
  let blocked = false;

  if (opts.requireZones && (!zones || zones.size === 0 || !inZone || !outZone)) {
    blocked = true;
    findings.push({
      code: 'FCG-001',
      severity: 'CRITICAL',
      points: 100,
      message: 'Fail-closed zone gate: source or destination zone is missing from the allow-list.',
    });
  }

  const inTrust = inZone?.trust ?? (rule.zoneIn === 'edge' ? 'edge' : 'internal');
  const outTrust = outZone?.trust ?? (rule.zoneOut === 'mgmt' ? 'mgmt' : rule.zoneOut === 'dmz' ? 'dmz' : 'internal');
  const isAnySrc = rule.srcCidr === '0.0.0.0/0' || rule.srcCidr === '::/0';
  const isAnyDst = rule.dstCidr === '0.0.0.0/0' || rule.dstCidr === '::/0';
  const { wildcard: wildcardPort, ports } = parsePorts(rule.portSpec);
  const hitsSensitivePort = ports.some((p) => SENSITIVE_PORTS.has(p));

  if (rule.action === 'allow') {
    if (isAnySrc && (hitsSensitivePort || wildcardPort)) {
      findings.push({ code: 'FCG-002', severity: 'CRITICAL', points: 75, message: `Unrestricted source (${rule.srcCidr}) exposes sensitive management/DB port(s) (${rule.portSpec}).` });
    }
    if ((isAnySrc && isAnyDst) || wildcardPort || rule.proto === 'any') {
      findings.push({ code: 'FCG-003', severity: 'CRITICAL', points: 75, message: 'Overly broad any-to-any or wildcard port/protocol allow rule violates least privilege.' });
    }
    if (inTrust === 'edge' && (ports.includes(80) || (ports.includes(443) && !rule.wafProtected))) {
      findings.push({
        code: 'FCG-004',
        severity: 'HIGH',
        points: 50,
        message: ports.includes(80)
          ? 'Edge allow rule exposes unencrypted HTTP (tcp/80); enforce HTTPS + WAF.'
          : 'Public edge tcp/443 rule has no WAF/reverse-proxy protection flag (waf=true).',
      });
    }
    const srcPrefix = cidrPrefixLen(rule.srcCidr);
    const broadCidr = (srcPrefix.version === 4 && srcPrefix.prefix > 0 && srcPrefix.prefix < 16) ||
      (srcPrefix.version === 6 && srcPrefix.prefix > 0 && srcPrefix.prefix < 48);
    if (!isAnySrc && broadCidr && (hitsSensitivePort || outTrust === 'mgmt')) {
      findings.push({ code: 'FCG-008', severity: 'HIGH', points: 50, message: `Broad CIDR (${rule.srcCidr}) targeting management zone or sensitive port (${rule.portSpec}).` });
    }
    if (rule.ttlHours === null || rule.ttlHours > 72) {
      findings.push({
        code: 'FCG-006',
        severity: 'MEDIUM',
        points: 25,
        message: rule.ttlHours === null ? 'Allow rule omits a temporary TTL bound (recommended 1h–72h).' : `Requested TTL (${rule.ttlHours}h) exceeds 72h standard exception window.`,
      });
    }
  }

  if (inTrust === 'edge' && rule.action === 'reject') {
    findings.push({ code: 'FCG-005', severity: 'MEDIUM', points: 25, message: 'Edge perimeter uses "reject" instead of "drop", leaking RST/ICMP responses to scanners.' });
  }

  const lowerReason = rule.reason.toLowerCase();
  if (!lowerReason || lowerReason.length < 12 || WEAK_REASONS.has(lowerReason)) {
    findings.push({ code: 'FCG-007', severity: 'LOW', points: 10, message: 'Change justification is missing or too generic (minimum 12 descriptive chars required).' });
  }

  if (opts.requireTtl && rule.ttlHours === null) {
    throw new UserError('Change proposals must specify ttl=<1..168>h.');
  }

  const riskScore = Math.min(100, findings.reduce((s, f) => s + f.points, 0));
  const severity = riskScore >= 75 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH' : riskScore >= 25 ? 'MEDIUM' : 'LOW';
  const requiredApprovals = severity === 'HIGH' || severity === 'CRITICAL' ? 2 : 1;
  return { rule, findings, riskScore, severity, requiredApprovals, blocked };
}

export function generateRollbackSnippets(req) {
  const protoFlag = req.proto === 'any' ? '' : ` proto ${req.proto}`;
  const portFlag = req.portSpec === 'any' ? '' : ` port ${req.portSpec}`;
  const ufw = `ufw delete ${req.action} from ${req.srcCidr} to ${req.dstCidr}${portFlag}${protoFlag}`;
  const nftPort = req.portSpec === 'any' || req.proto === 'any' ? '' : ` ${req.proto} dport { ${req.portSpec} }`;
  const nftables = `nft add rule inet filter forward iifname "${req.zoneIn}" oifname "${req.zoneOut}" ip saddr ${req.srcCidr} ip daddr ${req.dstCidr}${nftPort} counter drop comment "rollback:${req.id}"`;
  const fortigate = [
    'config firewall policy',
    `  edit 0 # locate rule comment "fcg:${req.id}" (${req.zoneIn}->${req.zoneOut})`,
    '    set status disable',
    '  next',
    'end',
  ].join('\n');
  return { ufw, nftables, fortigate };
}

export function renderMarkdownReport(req, findings, approvals) {
  const snippets = generateRollbackSnippets(req);
  const fLines = findings.length ? findings.map((f) => `- **${f.code}** (${f.severity}, +${f.points}): ${f.message}`) : ['- No risk findings detected.'];
  const aLines = approvals.length ? approvals.map((a) => `- Admin \`${a.adminId}\` -> **${a.decision}** (${a.note || 'no note'})`) : ['- No approvals recorded yet.'];
  return [
    `# Firewall Change Gate Report — ${req.id}`,
    '',
    `- **Status:** ${req.status}`,
    `- **Risk Score:** ${req.riskScore}/100 (${req.severity})`,
    `- **Approvals Required:** ${req.requiredApprovals}`,
    `- **Rule:** \`${req.action.toUpperCase()} ${req.srcCidr} -> ${req.dstCidr} (${req.proto}/${req.portSpec})\``,
    `- **Zones:** \`${req.zoneIn}\` -> \`${req.zoneOut}\` | **Vendor:** \`${req.vendor}\` | **WAF:** ${req.wafProtected ? 'yes' : 'no'}`,
    `- **TTL:** ${req.ttlHours}h | **Rule SHA-256:** \`${req.ruleHash}\``,
    `- **Justification:** ${req.reason}`,
    '',
    '## Risk Findings',
    ...fLines,
    '',
    '## Approval History',
    ...aLines,
    '',
    '## Rollback CLI Snippets',
    '```bash',
    snippets.ufw,
    snippets.nftables,
    '```',
  ].join('\n');
}

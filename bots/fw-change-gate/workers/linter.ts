import { UserError } from '@workers-lab/engine';

export type TrustLevel = 'edge' | 'dmz' | 'internal' | 'mgmt';
export type RuleAction = 'allow' | 'deny' | 'drop' | 'reject';
export type Vendor = 'ufw' | 'nftables' | 'fortigate';
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface ZoneRecord {
  name: string;
  cidr: string;
  trust: TrustLevel;
}

export interface ParsedRule {
  vendor: Vendor;
  action: RuleAction;
  srcCidr: string;
  dstCidr: string;
  proto: 'tcp' | 'udp' | 'icmp' | 'any';
  portSpec: string;
  zoneIn: string;
  zoneOut: string;
  wafProtected: boolean;
  ttlHours: number | null;
  reason: string;
}

export interface RiskFinding {
  code: string;
  severity: Severity;
  points: number;
  message: string;
}

export interface LintResult {
  rule: ParsedRule;
  findings: RiskFinding[];
  riskScore: number;
  severity: Severity;
  requiredApprovals: number;
  blocked: boolean;
}

export interface RequestView {
  id: string;
  vendor: string;
  action: string;
  src_cidr: string;
  dst_cidr: string;
  proto: string;
  port_spec: string;
  zone_in: string;
  zone_out: string;
  waf_protected: number;
  ttl_hours: number;
  reason: string;
  rule_hash: string;
  risk_score: number;
  severity: string;
  required_approvals: number;
  status: string;
  created_at: number;
  approved_at: number | null;
  expires_at: number | null;
}

const TRUST_LEVELS = new Set<TrustLevel>(['edge', 'dmz', 'internal', 'mgmt']);
const ACTIONS = new Set<RuleAction>(['allow', 'deny', 'drop', 'reject']);
const VENDORS = new Set<Vendor>(['ufw', 'nftables', 'fortigate']);
const PROTOS = new Set(['tcp', 'udp', 'icmp', 'any']);
const SENSITIVE_PORTS = new Set([22, 23, 3389, 445, 3306, 5432, 6379, 27017, 9200]);
const WEAK_REASONS = new Set(['test', 'temp', 'tmp', 'ntp', 'fix', 'urgent', 'debug', 'ok', 'none', 'na', 'n/a']);

export function validateTrust(raw: string): TrustLevel {
  const t = String(raw ?? '').trim().toLowerCase() as TrustLevel;
  if (!TRUST_LEVELS.has(t)) {
    throw new UserError('Trust level must be one of: edge, dmz, internal, mgmt.');
  }
  return t;
}

export function validateZoneName(raw: string): string {
  const name = String(raw ?? '').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9_-]{1,31}$/.test(name)) {
    throw new UserError('Zone name must be 2–32 chars (a-z, 0-9, -, _).');
  }
  return name;
}

/** Validates IPv4/IPv6 IP or CIDR (normalizing `any` -> `0.0.0.0/0` and bare IPs -> `/32` or `/128`). */
export function validateCidr(raw: string): string {
  const s = String(raw ?? '').trim().toLowerCase();
  if (!s) throw new UserError('CIDR cannot be empty.');
  if (s === 'any' || s === '*') return '0.0.0.0/0';

  if (s.includes(':')) {
    const [addr, prefixRaw] = s.split('/');
    if (!addr || !/^[0-9a-f:]+$/.test(addr) || addr.split(':').length > 8) {
      throw new UserError(`Invalid IPv6 CIDR: ${s}`);
    }
    const prefix = prefixRaw === undefined ? 128 : Number(prefixRaw);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) {
      throw new UserError(`Invalid IPv6 prefix: ${s}`);
    }
    return `${addr}/${prefix}`;
  }

  const [ip, prefixRaw] = s.split('/');
  const octets = (ip ?? '').split('.');
  if (octets.length !== 4 || octets.some((o) => !/^\d{1,3}$/.test(o) || Number(o) > 255)) {
    throw new UserError(`Invalid IPv4 CIDR: ${s}`);
  }
  const prefix = prefixRaw === undefined ? 32 : Number(prefixRaw);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new UserError(`Invalid IPv4 prefix: ${s}`);
  }
  return `${ip}/${prefix}`;
}

export function cidrPrefixLen(cidr: string): { version: 4 | 6; prefix: number } {
  const [, rawPrefix] = cidr.split('/');
  return {
    version: cidr.includes(':') ? 6 : 4,
    prefix: Number(rawPrefix ?? (cidr.includes(':') ? 128 : 32)),
  };
}

export function validatePortSpec(raw: string): string {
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
      if (!Number.isInteger(p) || p < 1 || p > 65535) {
        throw new UserError(`Invalid port: ${part}`);
      }
    }
  }
  return parts.join(',');
}

function parsePorts(portSpec: string): { wildcard: boolean; ports: number[] } {
  if (portSpec === 'any') return { wildcard: true, ports: [] };
  const ports: number[] = [];
  for (const part of portSpec.split(',')) {
    if (part.includes('-')) {
      const [a = 0, b = 0] = part.split('-').map(Number);
      if (b - a >= 1000) return { wildcard: true, ports };
      for (let p = a; p <= b && ports.length < 256; p++) ports.push(p);
    } else {
      ports.push(Number(part));
    }
  }
  return { wildcard: false, ports };
}

function parseTtlHours(raw: unknown): number | null {
  if (raw === undefined || raw === null || raw === '') return null;
  const s = String(raw).trim().toLowerCase();
  const m = /^(\d{1,4})\s*(h|hr|hrs|d)?$/.exec(s);
  if (!m) throw new UserError('TTL must be an integer in hours (1h–168h, e.g. 4h or 24).');
  const val = Number(m[1]);
  const hours = m[2] === 'd' ? val * 24 : val;
  if (!Number.isInteger(hours) || hours < 1 || hours > 168) {
    throw new UserError('TTL must be between 1 and 168 hours.');
  }
  return hours;
}

function tokenizeKeyValue(raw: string): Record<string, string> {
  const tokens: string[] = [];
  let cur = '';
  let quote: string | null = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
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

  const out: Record<string, string> = {};
  for (const tok of tokens) {
    const eq = tok.indexOf('=');
    if (eq > 0) {
      out[tok.slice(0, eq).trim().toLowerCase()] = tok.slice(eq + 1).trim();
    }
  }
  return out;
}

function parseUfwShorthand(raw: string): Record<string, string> | null {
  const norm = raw.trim().replace(/\s+/g, ' ');
  const m = /^(?:ufw\s+)?(allow|deny|drop|reject)\s+(.+)$/i.exec(norm);
  if (!m) return null;
  const out: Record<string, string> = { action: m[1]!.toLowerCase(), vendor: 'ufw' };
  const rest = m[2]!;
  const fromM = /\bfrom\s+(\S+)/i.exec(rest);
  const toM = /\bto\s+(\S+)/i.exec(rest);
  const portM = /\bport\s+(\S+)/i.exec(rest);
  const protoM = /\bproto\s+(\S+)/i.exec(rest);
  const zinM = /\bzone_in=(\S+)/i.exec(rest);
  const zoutM = /\bzone_out=(\S+)/i.exec(rest);
  const ttlM = /\bttl=(\S+)/i.exec(rest);
  const reasonM = /\breason=(?:"([^"]+)"|'([^']+)'|(\S+))/i.exec(rest);
  if (fromM) out.src = fromM[1]!;
  if (toM) out.dst = toM[1]!;
  if (portM) out.port = portM[1]!;
  if (protoM) out.proto = protoM[1]!;
  if (zinM) out.zone_in = zinM[1]!;
  if (zoutM) out.zone_out = zoutM[1]!;
  if (ttlM) out.ttl = ttlM[1]!;
  if (reasonM) out.reason = reasonM[1] ?? reasonM[2] ?? reasonM[3] ?? '';
  return out;
}

export function parseRuleSpec(raw: string): ParsedRule {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed || trimmed.length > 2000) {
    throw new UserError('Rule specification must be 1–2000 characters.');
  }

  let obj: Record<string, unknown>;
  if (trimmed.startsWith('{')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new UserError('Invalid JSON rule specification.');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new UserError('JSON rule must be an object.');
    }
    obj = parsed as Record<string, unknown>;
  } else if (/^(?:ufw\s+)?(?:allow|deny|drop|reject)\b/i.test(trimmed)) {
    const ufw = parseUfwShorthand(trimmed);
    if (!ufw) {
      throw new UserError('Invalid UFW rule shorthand.');
    }
    obj = ufw;
  } else {
    const kv = tokenizeKeyValue(trimmed);
    if (Object.keys(kv).length >= 3) {
      obj = kv;
    } else {
      throw new UserError(
        'Use key=value (e.g. src=0.0.0.0/0 dst=10.0.2.10/32 proto=tcp port=22 action=allow zone_in=edge zone_out=mgmt ttl=4h reason="SSH maintenance"), JSON, or UFW syntax.',
      );
    }
  }

  const vendorRaw = String(obj.vendor ?? 'ufw').trim().toLowerCase() as Vendor;
  if (!VENDORS.has(vendorRaw)) throw new UserError('Vendor must be one of: ufw, nftables, fortigate.');

  const actionRaw = String(obj.action ?? 'allow').trim().toLowerCase() as RuleAction;
  if (!ACTIONS.has(actionRaw)) throw new UserError('Action must be one of: allow, deny, drop, reject.');

  const protoRaw = String(obj.proto ?? 'tcp').trim().toLowerCase();
  if (!PROTOS.has(protoRaw)) throw new UserError('Protocol must be one of: tcp, udp, icmp, any.');

  const srcCidr = validateCidr(String(obj.src ?? obj.src_cidr ?? ''));
  const dstCidr = validateCidr(String(obj.dst ?? obj.dst_cidr ?? '0.0.0.0/0'));
  const portSpec = protoRaw === 'icmp' ? 'any' : validatePortSpec(String(obj.port ?? obj.port_spec ?? 'any'));
  const zoneIn = validateZoneName(String(obj.zone_in ?? obj.zoneIn ?? 'edge'));
  const zoneOut = validateZoneName(String(obj.zone_out ?? obj.zoneOut ?? 'dmz'));
  const wafRaw = obj.waf ?? obj.waf_protected ?? false;
  const wafProtected = wafRaw === true || String(wafRaw).toLowerCase() === 'true' || wafRaw === 1 || wafRaw === '1';
  const ttlHours = parseTtlHours(obj.ttl ?? obj.ttl_hours ?? obj.ttlHours);
  const reason = String(obj.reason ?? '').trim().slice(0, 240);

  return {
    vendor: vendorRaw,
    action: actionRaw,
    srcCidr,
    dstCidr,
    proto: protoRaw as ParsedRule['proto'],
    portSpec,
    zoneIn,
    zoneOut,
    wafProtected,
    ttlHours,
    reason,
  };
}

export function canonicalRuleString(r: ParsedRule): string {
  return [
    r.vendor,
    r.action,
    r.srcCidr,
    r.dstCidr,
    r.proto,
    r.portSpec,
    r.zoneIn,
    r.zoneOut,
    r.wafProtected ? 'waf=1' : 'waf=0',
    r.ttlHours ?? 'no-ttl',
  ].join('|');
}

export function evaluateRule(
  rule: ParsedRule,
  zones?: Map<string, ZoneRecord>,
  opts: { requireZones?: boolean; requireTtl?: boolean } = {},
): LintResult {
  const findings: RiskFinding[] = [];
  const inZone = zones?.get(rule.zoneIn);
  const outZone = zones?.get(rule.zoneOut);
  let blocked = false;

  if (opts.requireZones) {
    if (!zones || zones.size === 0 || !inZone || !outZone) {
      blocked = true;
      findings.push({
        code: 'FCG-001',
        severity: 'CRITICAL',
        points: 100,
        message: 'Fail-closed zone gate: source or destination zone is missing from the allow-list.',
      });
    }
  }

  const inTrust: TrustLevel = inZone?.trust ?? (rule.zoneIn === 'edge' ? 'edge' : 'internal');
  const outTrust: TrustLevel = outZone?.trust ?? (rule.zoneOut === 'mgmt' ? 'mgmt' : rule.zoneOut === 'dmz' ? 'dmz' : 'internal');
  const isAnySrc = rule.srcCidr === '0.0.0.0/0' || rule.srcCidr === '::/0';
  const isAnyDst = rule.dstCidr === '0.0.0.0/0' || rule.dstCidr === '::/0';
  const { wildcard: wildcardPort, ports } = parsePorts(rule.portSpec);
  const hitsSensitivePort = ports.some((p) => SENSITIVE_PORTS.has(p));

  if (rule.action === 'allow') {
    if (isAnySrc && (hitsSensitivePort || wildcardPort)) {
      findings.push({
        code: 'FCG-002',
        severity: 'CRITICAL',
        points: 75,
        message: `Unrestricted source (${rule.srcCidr}) exposes sensitive management/DB port(s) (${rule.portSpec}).`,
      });
    }

    if ((isAnySrc && isAnyDst) || wildcardPort || rule.proto === 'any') {
      findings.push({
        code: 'FCG-003',
        severity: 'CRITICAL',
        points: 75,
        message: 'Overly broad any-to-any or wildcard port/protocol allow rule violates least privilege.',
      });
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
      findings.push({
        code: 'FCG-008',
        severity: 'HIGH',
        points: 50,
        message: `Broad CIDR (${rule.srcCidr}) targeting management zone or sensitive port (${rule.portSpec}).`,
      });
    }

    if (rule.ttlHours === null || rule.ttlHours > 72) {
      findings.push({
        code: 'FCG-006',
        severity: 'MEDIUM',
        points: 25,
        message: rule.ttlHours === null
          ? 'Allow rule omits a temporary TTL bound (recommended 1h–72h).'
          : `Requested TTL (${rule.ttlHours}h) exceeds 72h standard exception window.`,
      });
    }
  }

  if (inTrust === 'edge' && rule.action === 'reject') {
    findings.push({
      code: 'FCG-005',
      severity: 'MEDIUM',
      points: 25,
      message: 'Edge perimeter uses "reject" instead of "drop", leaking RST/ICMP responses to scanners.',
    });
  }

  const lowerReason = rule.reason.toLowerCase();
  if (!lowerReason || lowerReason.length < 12 || WEAK_REASONS.has(lowerReason)) {
    findings.push({
      code: 'FCG-007',
      severity: 'LOW',
      points: 10,
      message: 'Change justification is missing or too generic (minimum 12 descriptive chars required).',
    });
  }

  if (opts.requireTtl && rule.ttlHours === null) {
    throw new UserError('Change proposals must specify ttl=<1..168>h (e.g. ttl=4h).');
  }

  const riskScore = Math.min(100, findings.reduce((sum, f) => sum + f.points, 0));
  const severity: Severity =
    riskScore >= 75 ? 'CRITICAL'
      : riskScore >= 50 ? 'HIGH'
        : riskScore >= 25 ? 'MEDIUM'
          : 'LOW';

  const requiredApprovals = severity === 'HIGH' || severity === 'CRITICAL' ? 2 : 1;

  return { rule, findings, riskScore, severity, requiredApprovals, blocked };
}

export function generateRollbackSnippets(req: {
  id: string;
  action: string;
  src_cidr: string;
  dst_cidr: string;
  proto: string;
  port_spec: string;
  zone_in: string;
  zone_out: string;
}): { ufw: string; nftables: string; fortigate: string } {
  const protoFlag = req.proto === 'any' ? '' : ` proto ${req.proto}`;
  const portFlag = req.port_spec === 'any' ? '' : ` port ${req.port_spec}`;
  const ufw = `ufw delete ${req.action} from ${req.src_cidr} to ${req.dst_cidr}${portFlag}${protoFlag}`;
  const nftPort = req.port_spec === 'any' || req.proto === 'any' ? '' : ` ${req.proto} dport { ${req.port_spec} }`;
  const nftables = `nft add rule inet filter forward iifname "${req.zone_in}" oifname "${req.zone_out}" ip saddr ${req.src_cidr} ip daddr ${req.dst_cidr}${nftPort} counter drop comment "rollback:${req.id}"`;
  const fortigate = [
    'config firewall policy',
    `  edit 0 # locate rule comment "fcg:${req.id}" (${req.zone_in}->${req.zone_out})`,
    '    set status disable',
    '  next',
    'end',
  ].join('\n');
  return { ufw, nftables, fortigate };
}

export function renderMarkdownReport(
  req: RequestView,
  findings: { code: string; severity: string; points: number; message: string }[],
  approvals: { admin_id: number; decision: string; note: string; created_at: number }[],
): string {
  const snippets = generateRollbackSnippets(req);
  const findingLines = findings.length
    ? findings.map((f) => `- **${f.code}** (${f.severity}, +${f.points}): ${f.message}`)
    : ['- No risk findings detected.'];
  const approvalLines = approvals.length
    ? approvals.map((a) => `- Admin \`${a.admin_id}\` -> **${a.decision}** (${a.note || 'no note'}) at ${new Date(a.created_at * 1000).toISOString()}`)
    : ['- No approvals recorded yet.'];

  return [
    `# Firewall Change Gate Report — ${req.id}`,
    '',
    `- **Status:** ${req.status}`,
    `- **Risk Score:** ${req.risk_score}/100 (${req.severity})`,
    `- **Approvals Required:** ${req.required_approvals}`,
    `- **Rule:** \`${req.action.toUpperCase()} ${req.src_cidr} -> ${req.dst_cidr} (${req.proto}/${req.port_spec})\``,
    `- **Zones:** \`${req.zone_in}\` -> \`${req.zone_out}\` | **Vendor:** \`${req.vendor}\` | **WAF:** ${req.waf_protected ? 'yes' : 'no'}`,
    `- **TTL:** ${req.ttl_hours}h | **Rule SHA-256:** \`${req.rule_hash}\``,
    `- **Justification:** ${req.reason}`,
    '',
    '## Risk Findings',
    ...findingLines,
    '',
    '## Approval History',
    ...approvalLines,
    '',
    '## Rollback CLI Snippets',
    '### UFW',
    '```bash',
    snippets.ufw,
    '```',
    '### nftables',
    '```bash',
    snippets.nftables,
    '```',
    '### FortiGate',
    '```text',
    snippets.fortigate,
    '```',
  ].join('\n');
}

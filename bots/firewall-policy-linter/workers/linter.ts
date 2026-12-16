import { UserError } from '@workers-lab/engine';

export type FirewallEngine = 'ufw' | 'nftables';
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface LintFinding {
  ruleLine: number;
  severity: Severity;
  code: string;
  message: string;
  fix: string;
}

export interface LintReport {
  engine: FirewallEngine;
  rulesAnalyzed: number;
  riskScore: number;
  severity: Severity;
  findings: LintFinding[];
}

export interface FirewallProduct {
  id: string;
  name: string;
  vendor: string;
  segment: 'smb' | 'branch' | 'datacenter' | 'cloud';
  throughputGbps: number;
  ngfwGbps: number;
  openSource: boolean;
  highlights: string;
}

const SENSITIVE_PORTS: Record<number, string> = {
  22: 'SSH',
  23: 'Telnet',
  445: 'SMB',
  3306: 'MySQL',
  3389: 'RDP',
  5432: 'PostgreSQL',
  6379: 'Redis',
  27017: 'MongoDB',
};

const CLEARTEXT_PORTS: Record<number, string> = {
  21: 'FTP',
  23: 'Telnet',
  80: 'HTTP',
  161: 'SNMP',
};

export const HARDENED_PROFILES: Record<string, { title: string; engine: FirewallEngine; rules: string }> = {
  'ssh-hardened': {
    title: 'UFW Bastion / SSH Hardened',
    engine: 'ufw',
    rules: [
      'ufw default deny incoming',
      'ufw default allow outgoing',
      'ufw allow from 10.10.0.0/24 to any port 22 proto tcp',
      'ufw allow 443/tcp',
    ].join('\n'),
  },
  'web-edge': {
    title: 'UFW Public Web Edge',
    engine: 'ufw',
    rules: [
      'ufw default deny incoming',
      'ufw default allow outgoing',
      'ufw allow 443/tcp',
      'ufw allow from 192.168.10.0/24 to any port 22 proto tcp',
    ].join('\n'),
  },
  'nft-baseline': {
    title: 'nftables Stateful Host Baseline',
    engine: 'nftables',
    rules: [
      'type filter hook input priority 0; policy drop;',
      'ct state established,related accept',
      'iif lo accept',
      'ip saddr 10.20.0.0/24 tcp dport 22 accept',
      'tcp dport 443 accept',
    ].join('\n'),
  },
};

export const FIREWALL_PRODUCTS: FirewallProduct[] = [
  {
    id: 'opnsense-dec750',
    name: 'OPNsense DEC750',
    vendor: 'Deciso (Open-Source)',
    segment: 'smb',
    throughputGbps: 10,
    ngfwGbps: 2.2,
    openSource: true,
    highlights: 'pf-based stateful firewall, WireGuard/IPsec, Suricata IDS/IPS, zero license lock-in',
  },
  {
    id: 'fortigate-60f',
    name: 'FortiGate 60F',
    vendor: 'Fortinet',
    segment: 'smb',
    throughputGbps: 10,
    ngfwGbps: 1.0,
    openSource: false,
    highlights: 'ASIC-accelerated SD-WAN, SSL inspection, FortiGuard IPS/AV for small offices',
  },
  {
    id: 'paloalto-pa440',
    name: 'PA-440 NGFW',
    vendor: 'Palo Alto Networks',
    segment: 'branch',
    throughputGbps: 2.9,
    ngfwGbps: 1.6,
    openSource: false,
    highlights: 'App-ID L7 inspection, User-ID, Zero Trust branch segmentation',
  },
  {
    id: 'fortigate-200f',
    name: 'FortiGate 200F',
    vendor: 'Fortinet',
    segment: 'branch',
    throughputGbps: 27,
    ngfwGbps: 3.5,
    openSource: false,
    highlights: 'High-density 10G SFP+ campus/branch NGFW with hardware TLS 1.3 inspection',
  },
  {
    id: 'paloalto-pa3410',
    name: 'PA-3410 Data Center NGFW',
    vendor: 'Palo Alto Networks',
    segment: 'datacenter',
    throughputGbps: 42,
    ngfwGbps: 19.5,
    openSource: false,
    highlights: 'Active/Active HA, VXLAN/Geneve inspection, ultra-low latency core segmentation',
  },
  {
    id: 'cf-magic-firewall',
    name: 'Cloudflare Magic Firewall + WAF',
    vendor: 'Cloudflare',
    segment: 'cloud',
    throughputGbps: 100,
    ngfwGbps: 100,
    openSource: false,
    highlights: 'Anycast L3/L4 nftables-syntax edge filtering, DDoS mitigation, Zero Trust egress',
  },
];

function scoreToSeverity(score: number): Severity {
  if (score >= 70) return 'CRITICAL';
  if (score >= 40) return 'HIGH';
  if (score >= 15) return 'MEDIUM';
  return 'LOW';
}

function isUnrestrictedSource(line: string): boolean {
  if (/\b(0\.0\.0\.0\/0|::\/0|from\s+any)\b/i.test(line)) return true;
  if (/\b(ip\s+saddr|ip6\s+saddr|from)\s+\d+\.\d+\.\d+\.\d+\/(2[4-9]|3[0-2]|1[6-9])\b/i.test(line)) return false;
  return true;
}

export function lintFirewallPolicy(rawInput: string): LintReport {
  const cleaned = String(rawInput ?? '').trim();
  if (!cleaned) {
    throw new UserError('Provide UFW or nftables rules to audit (e.g. /lint ufw allow 22/tcp).');
  }
  if (cleaned.length > 4000) {
    throw new UserError('Ruleset exceeds 4,000 characters. Split into smaller policy blocks.');
  }

  // Support semicolon-separated single-line CLI pastes as well as multi-line rulesets
  const lines = cleaned
    .split(/\r?\n|(?<=;)\s*/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));

  if (!lines.length || lines.length > 80) {
    throw new UserError('Provide between 1 and 80 non-comment firewall rule lines.');
  }

  const ufwPattern = /^(sudo\s+)?ufw\s+(default|allow|deny|reject|limit|insert|route)\b/i;
  const nftPattern = /^(add\s+rule|table|chain|type\s+filter|policy\s+(accept|drop)|ct\s+state|iif|oif|ip\s+|ip6\s+|tcp\s+|udp\s+|icmp\b)/i;

  let ufwCount = 0;
  let nftCount = 0;
  for (const line of lines) {
    if (ufwPattern.test(line)) ufwCount += 1;
    else if (nftPattern.test(line)) nftCount += 1;
    else {
      throw new UserError(`Unrecognized rule syntax: "${line.slice(0, 60)}". Expected UFW or nftables syntax.`);
    }
  }

  const engine: FirewallEngine = nftCount > ufwCount ? 'nftables' : 'ufw';
  const findings: LintFinding[] = [];
  let hasDefaultDeny = false;
  let hasStatefulEstablished = false;

  lines.forEach((line, idx) => {
    const ruleLine = idx + 1;

    if (/default\s+(deny|reject)\s+incoming/i.test(line) || /policy\s+drop\b/i.test(line)) {
      hasDefaultDeny = true;
    }
    if (/ct\s+state\s+.*established/i.test(line)) {
      hasStatefulEstablished = true;
    }

    // Check 1: Default allow/accept incoming
    if (/default\s+allow\s+incoming/i.test(line) || /policy\s+accept\b/i.test(line)) {
      findings.push({
        ruleLine,
        severity: 'CRITICAL',
        code: 'DEFAULT_ACCEPT_INBOUND',
        message: 'Inbound chain defaults to ALLOW/ACCEPT, violating zero-trust default-deny posture.',
        fix: engine === 'ufw' ? 'ufw default deny incoming' : 'type filter hook input priority 0; policy drop;',
      });
    }

    const isAllowRule = /\bufw\s+(insert\s+\d+\s+)?allow\b/i.test(line) || (/\baccept\b/i.test(line) && !/ct\s+state|iif\s+lo/i.test(line));
    if (!isAllowRule) return;

    // Check 2: Wildcard allow-all
    if (/\bufw\s+allow\s+(from\s+any\s+to\s+any|any)\s*$/i.test(line) || /^(ip\s+saddr\s+0\.0\.0\.0\/0\s+)?accept\s*;?$/i.test(line)) {
      findings.push({
        ruleLine,
        severity: 'CRITICAL',
        code: 'WILDCARD_ALLOW_ALL',
        message: 'Unfiltered allow-all rule exposes every listening TCP/UDP service.',
        fix: 'Remove wildcard allow and permit only explicit destination ports.',
      });
      return;
    }

    // Extract port numbers
    const portMatches = [...line.matchAll(/(?:port\s+|dport\s+|allow\s+(?:from\s+\S+\s+to\s+\S+\s+port\s+)?)(\d{1,5})(?::(\d{1,5}))?/gi)];
    const ports: number[] = [];
    for (const m of portMatches) {
      const start = Number(m[1]);
      const end = m[2] ? Number(m[2]) : start;
      if (end - start >= 100) {
        findings.push({
          ruleLine,
          severity: 'HIGH',
          code: 'BROAD_PORT_RANGE',
          message: `Wide port range ${start}:${end} increases attack surface.`,
          fix: 'Restrict rule to specific service ports instead of wide ranges.',
        });
      }
      ports.push(start);
    }

    const unrestricted = isUnrestrictedSource(line);
    for (const port of ports) {
      if (SENSITIVE_PORTS[port] && unrestricted) {
        findings.push({
          ruleLine,
          severity: 'CRITICAL',
          code: `EXPOSED_${SENSITIVE_PORTS[port].toUpperCase()}`,
          message: `${SENSITIVE_PORTS[port]} (port ${port}) is exposed to any source IP.`,
          fix: engine === 'ufw'
            ? `ufw allow from 10.10.0.0/24 to any port ${port} proto tcp`
            : `ip saddr 10.10.0.0/24 tcp dport ${port} accept`,
        });
      } else if (CLEARTEXT_PORTS[port]) {
        findings.push({
          ruleLine,
          severity: 'MEDIUM',
          code: `CLEARTEXT_${CLEARTEXT_PORTS[port].toUpperCase()}`,
          message: `Cleartext service ${CLEARTEXT_PORTS[port]} (port ${port}) permitted without encryption.`,
          fix: port === 80 ? 'Redirect HTTP (80) to HTTPS (443) with HSTS.' : `Replace ${CLEARTEXT_PORTS[port]} with encrypted alternative.`,
        });
      }
    }
  });

  if (engine === 'nftables' && !hasStatefulEstablished && lines.length > 1) {
    findings.push({
      ruleLine: 1,
      severity: 'LOW',
      code: 'MISSING_CT_ESTABLISHED',
      message: 'nftables ruleset lacks explicit "ct state established,related accept" fast-path rule.',
      fix: 'ct state established,related accept',
    });
  }

  if (!hasDefaultDeny && findings.length === 0) {
    findings.push({
      ruleLine: 1,
      severity: 'LOW',
      code: 'IMPLICIT_DEFAULT_POLICY',
      message: 'Explicit default-deny incoming rule was not included in snippet.',
      fix: engine === 'ufw' ? 'ufw default deny incoming' : 'type filter hook input priority 0; policy drop;',
    });
  }

  const weights: Record<Severity, number> = { CRITICAL: 45, HIGH: 25, MEDIUM: 15, LOW: 5 };
  const rawScore = findings.reduce((acc, f) => acc + weights[f.severity], 0);
  const riskScore = Math.min(100, rawScore);

  return {
    engine,
    rulesAnalyzed: lines.length,
    riskScore,
    severity: scoreToSeverity(riskScore),
    findings,
  };
}

export function findFirewallProducts(filter: { segment?: string; minGbps?: number; openSourceOnly?: boolean } = {}): FirewallProduct[] {
  const seg = (filter.segment ?? '').trim().toLowerCase();
  const minGbps = Number(filter.minGbps ?? 0);
  if (seg && !['all', 'smb', 'branch', 'datacenter', 'cloud'].includes(seg)) {
    throw new UserError('Segment must be one of: smb, branch, datacenter, cloud.');
  }
  if (!Number.isFinite(minGbps) || minGbps < 0 || minGbps > 1000) {
    throw new UserError('Throughput filter must be between 0 and 1000 Gbps.');
  }
  return FIREWALL_PRODUCTS.filter((p) => {
    if (seg && seg !== 'all' && p.segment !== seg) return false;
    if (minGbps > 0 && p.throughputGbps < minGbps) return false;
    if (filter.openSourceOnly && !p.openSource) return false;
    return true;
  });
}

import { inAnyCidr, isPublicTarget, parseIp, PRIVATE_CIDRS, sha256Hex, UserError } from '@workers-lab/engine';

/** Official Cloudflare published IPv4 edge CIDR baseline (refreshed dynamically on cron/cache). */
export const DEFAULT_CF_IPV4: readonly string[] = [
  '173.245.48.0/20',
  '103.21.244.0/22',
  '103.22.200.0/22',
  '103.31.4.0/22',
  '141.101.64.0/18',
  '108.162.192.0/18',
  '190.93.240.0/20',
  '188.114.96.0/20',
  '197.234.240.0/22',
  '198.41.128.0/17',
  '162.158.0.0/15',
  '104.16.0.0/13',
  '104.24.0.0/14',
  '172.64.0.0/13',
  '131.0.72.0/22',
];

/** Official Cloudflare published IPv6 edge CIDR baseline. */
export const DEFAULT_CF_IPV6: readonly string[] = [
  '2400:cb00::/32',
  '2606:4700::/32',
  '2803:f800::/32',
  '2405:b500::/32',
  '2405:8100::/32',
  '2a06:98c0::/29',
  '2c0f:f248::/32',
];

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type FirewallFormat = 'ufw' | 'nftables' | 'nginx';

export interface CloakingFinding {
  code: string;
  severity: Severity;
  title: string;
  detail: string;
  remediation: string;
}

export interface DnsSnapshot {
  a: string[];
  aaaa: string[];
  cname: string[];
  mx: string[];
  txt: string[];
  caa: string[];
}

export interface EdgeHeadersSnapshot {
  status: number;
  cfRay: string | null;
  server: string | null;
  hsts: string | null;
  xcto: string | null;
  altSvc: string | null;
}

export interface CloakingReport {
  domain: string;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  cloaked: boolean;
  dns: DnsSnapshot;
  edge: EdgeHeadersSnapshot;
  findings: CloakingFinding[];
}

export interface CidrBundle {
  ipv4: string[];
  ipv6: string[];
  sha256: string;
  fetchedAt: number;
}

export interface FirewallLintFinding {
  code: string;
  severity: Severity;
  line: number;
  title: string;
  detail: string;
  fix: string;
}

export interface FirewallLintReport {
  risk: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'CLEAN';
  findings: FirewallLintFinding[];
  linesChecked: number;
}

const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const CIDR_V4_RE = /^(?:\d{1,3}\.){3}\d{1,3}\/(?:[0-9]|[12]\d|3[0-2])$/;
const CIDR_V6_RE = /^[0-9a-f:]+\/(?:[0-9]|[1-9]\d|1[01]\d|12[0-8])$/i;

/**
 * Validates and normalizes a public domain name.
 * Rejects IP literals, schemes with credentials/paths, wildcards, localhost, and private suffixes.
 */
export function normalizeDomain(raw: string): string {
  const trimmed = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!trimmed) throw new UserError('Provide a public domain name (e.g. example.com).');
  if (trimmed.includes('://') || trimmed.includes('/') || trimmed.includes('@') || trimmed.includes('*')) {
    throw new UserError('Enter a bare public domain name only (no URL scheme, path, wildcard, or credentials).');
  }
  if (parseIp(trimmed)) {
    throw new UserError('IP literals are not allowed. Use a public domain name.');
  }
  if (!DOMAIN_RE.test(trimmed)) {
    throw new UserError('Invalid domain format. Expected a public hostname like app.example.com.');
  }
  if (!isPublicTarget(`https://${trimmed}/`)) {
    throw new UserError('Private, loopback, or internal targets are blocked.');
  }
  return trimmed;
}

export function isCloudflareIp(ip: string, cidrs: readonly string[] = [...DEFAULT_CF_IPV4, ...DEFAULT_CF_IPV6]): boolean {
  if (!parseIp(ip)) return false;
  return inAnyCidr(ip, cidrs);
}

/** Deterministic score grading. */
export function gradeFromScore(score: number): 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

/** Extracts IPv4/IPv6 CIDR lines from Cloudflare's text endpoint. */
export function parseCidrList(text: string, family: 'v4' | 'v6'): string[] {
  const re = family === 'v4' ? CIDR_V4_RE : CIDR_V6_RE;
  const seen = new Set<string>();
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (re.test(line)) seen.add(line);
  }
  return [...seen].sort();
}

export async function buildCidrBundle(ipv4: readonly string[], ipv6: readonly string[], now = Math.floor(Date.now() / 1000)): Promise<CidrBundle> {
  const v4 = [...ipv4].sort();
  const v6 = [...ipv6].sort();
  const sha256 = await sha256Hex(`${v4.join('\n')}\n---\n${v6.join('\n')}`);
  return { ipv4: v4, ipv6: v6, sha256, fetchedAt: now };
}

/** Fetches official Cloudflare IPv4 & IPv6 CIDR lists; falls back to baseline on network error. */
export async function fetchCloudflareCidrs(now = Math.floor(Date.now() / 1000)): Promise<CidrBundle> {
  try {
    const [r4, r6] = await Promise.all([
      fetch('https://www.cloudflare.com/ips-v4', { redirect: 'manual' }),
      fetch('https://www.cloudflare.com/ips-v6', { redirect: 'manual' }),
    ]);
    if (r4.ok && r6.ok) {
      const v4 = parseCidrList(await r4.text(), 'v4');
      const v6 = parseCidrList(await r6.text(), 'v6');
      if (v4.length >= 10 && v6.length >= 5) {
        return buildCidrBundle(v4, v6, now);
      }
    }
  } catch {
    // Fall back to built-in official baseline
  }
  return buildCidrBundle(DEFAULT_CF_IPV4, DEFAULT_CF_IPV6, now);
}

interface DohAnswer {
  data?: string;
}

async function queryDoh(domain: string, type: 'A' | 'AAAA' | 'CNAME' | 'MX' | 'TXT' | 'CAA'): Promise<string[]> {
  try {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}`;
    const res = await fetch(url, {
      headers: { accept: 'application/dns-json' },
      redirect: 'manual',
    });
    if (!res.ok) return [];
    const data = (await res.json()) as { Answer?: DohAnswer[] };
    return (data.Answer ?? [])
      .map((a) => String(a.data ?? '').trim().replace(/^"|"$/g, ''))
      .filter(Boolean);
  } catch {
    return [];
  }
}

/** Passive DoH lookup + single passive HTTPS edge header fetch (no redirect following, no active probing). */
export async function collectPassivePosture(domain: string): Promise<{ dns: DnsSnapshot; edge: EdgeHeadersSnapshot }> {
  const safeDomain = normalizeDomain(domain);
  const targetUrl = `https://${safeDomain}/`;
  if (!isPublicTarget(targetUrl)) throw new UserError('Target failed public SSRF guard.');

  const [a, aaaa, cname, mx, txt, caa] = await Promise.all([
    queryDoh(safeDomain, 'A'),
    queryDoh(safeDomain, 'AAAA'),
    queryDoh(safeDomain, 'CNAME'),
    queryDoh(safeDomain, 'MX'),
    queryDoh(safeDomain, 'TXT'),
    queryDoh(safeDomain, 'CAA'),
  ]);

  let edge: EdgeHeadersSnapshot = {
    status: 0,
    cfRay: null,
    server: null,
    hsts: null,
    xcto: null,
    altSvc: null,
  };

  try {
    const res = await fetch(targetUrl, {
      method: 'GET',
      redirect: 'manual',
      headers: { 'user-agent': 'workers-lab-origin-shield/1.0 (passive-posture-check)' },
    });
    edge = {
      status: res.status,
      cfRay: res.headers.get('cf-ray'),
      server: res.headers.get('server'),
      hsts: res.headers.get('strict-transport-security'),
      xcto: res.headers.get('x-content-type-options'),
      altSvc: res.headers.get('alt-svc'),
    };
    await res.body?.cancel();
  } catch {
    // Keep status 0 so analyzer reports unreachable edge cleanly
  }

  return { dns: { a, aaaa, cname, mx, txt, caa }, edge };
}

/**
 * Pure deterministic edge-to-origin cloaking & bypass analyzer.
 * Detects direct origin IP exposure, SPF ip4/ip6 origin leaks, MX apex co-location, missing edge proxy, HSTS, and CAA.
 */
export function analyzeCloaking(
  domain: string,
  dns: DnsSnapshot,
  edge: EdgeHeadersSnapshot,
  cidrs: readonly string[] = [...DEFAULT_CF_IPV4, ...DEFAULT_CF_IPV6],
): CloakingReport {
  const findings: CloakingFinding[] = [];
  let score = 100;

  const resolvedIps = [...dns.a, ...dns.aaaa].filter((ip) => Boolean(parseIp(ip)));
  const nonCfIps = resolvedIps.filter((ip) => !isCloudflareIp(ip, cidrs));
  const privateIps = resolvedIps.filter((ip) => inAnyCidr(ip, PRIVATE_CIDRS));

  if (resolvedIps.length === 0) {
    score -= 20;
    findings.push({
      code: 'OS-000',
      severity: 'MEDIUM',
      title: 'No public A/AAAA records resolved',
      detail: 'Passive DoH returned no A or AAAA records for this hostname.',
      remediation: 'Verify DNS delegation and proxied A/AAAA/CNAME records.',
    });
  }

  if (nonCfIps.length > 0) {
    score -= 40;
    findings.push({
      code: 'OS-001',
      severity: 'CRITICAL',
      title: 'Direct origin IP exposed outside Cloudflare edge CIDRs',
      detail: `${nonCfIps.length} resolved IP(s) (${nonCfIps.slice(0, 3).join(', ')}) fall outside official Cloudflare edge ranges, allowing direct WAF bypass.`,
      remediation: 'Enable orange-cloud proxy, rotate exposed origin IP, and lock origin port 80/443 strictly to Cloudflare CIDRs + mTLS.',
    });
  }

  if (privateIps.length > 0) {
    score -= 15;
    findings.push({
      code: 'OS-002',
      severity: 'HIGH',
      title: 'RFC1918/private IP published in public DNS',
      detail: `Public DNS exposes private address(es): ${privateIps.join(', ')}.`,
      remediation: 'Remove internal/private addresses from public authoritative DNS zones.',
    });
  }

  // Check SPF records for origin IP leakage or overly permissive qualifiers
  const spfRecords = dns.txt.filter((t) => t.toLowerCase().startsWith('v=spf1'));
  for (const spf of spfRecords) {
    const leakedIps: string[] = [];
    for (const m of spf.matchAll(/\bip[46]:([^\s]+)/gi)) {
      const candidate = m[1]!.split('/')[0]!;
      if (parseIp(candidate) && !isCloudflareIp(candidate, cidrs)) {
        leakedIps.push(m[1]!);
      }
    }
    if (leakedIps.length > 0) {
      score -= 20;
      findings.push({
        code: 'OS-003',
        severity: 'HIGH',
        title: 'SPF record leaks non-edge origin IP block(s)',
        detail: `SPF declares ip4/ip6 mechanism(s) (${leakedIps.slice(0, 3).join(', ')}) that can reveal the origin host behind the WAF.`,
        remediation: 'Send outbound mail through a dedicated mail provider separate from the web origin IP.',
      });
    }
    if (/\s\+all\b/i.test(spf)) {
      score -= 15;
      findings.push({
        code: 'OS-004',
        severity: 'HIGH',
        title: 'Permissive SPF +all policy',
        detail: 'SPF ends with +all, permitting any host to spoof mail for the domain.',
        remediation: 'Change +all to -all (hard fail) or ~all.',
      });
    }
  }

  // Check MX co-location with apex domain
  const apexMx = dns.mx.filter((m) => {
    const host = m.split(/\s+/).pop()?.toLowerCase().replace(/\.$/, '') ?? '';
    return host === domain || host === `mail.${domain}`;
  });
  if (apexMx.length > 0) {
    score -= 10;
    findings.push({
      code: 'OS-005',
      severity: 'MEDIUM',
      title: 'MX record points to apex or same-zone mail subdomain',
      detail: `MX entry (${apexMx[0]}) often shares infrastructure with the unproxied origin IP.`,
      remediation: 'Isolate mail servers on separate IPs or managed email routing so MX DNS cannot reveal the web origin.',
    });
  }

  if (edge.status > 0 && !edge.cfRay) {
    score -= 15;
    findings.push({
      code: 'OS-006',
      severity: 'HIGH',
      title: 'Missing Cloudflare edge signal (CF-Ray)',
      detail: `HTTPS response (HTTP ${edge.status}) did not include a CF-Ray header (server: ${edge.server ?? 'unknown'}).`,
      remediation: 'Ensure traffic traverses the Cloudflare edge proxy and block direct origin connections.',
    });
  }

  if (edge.status > 0 && !edge.hsts) {
    score -= 10;
    findings.push({
      code: 'OS-007',
      severity: 'MEDIUM',
      title: 'Missing Strict-Transport-Security (HSTS)',
      detail: 'No HSTS header observed on the edge HTTPS response.',
      remediation: 'Enable HSTS (max-age=31536000; includeSubDomains) to prevent protocol downgrade.',
    });
  }

  if (dns.caa.length === 0) {
    score -= 5;
    findings.push({
      code: 'OS-008',
      severity: 'LOW',
      title: 'No DNS CAA record configured',
      detail: 'Any Certificate Authority may issue certificates for this domain.',
      remediation: 'Publish CAA records restricting issuance to authorized CAs (e.g. letsencrypt.org / pki.goog).',
    });
  }

  const finalScore = Math.max(0, Math.min(100, score));
  const cloaked = resolvedIps.length > 0 && nonCfIps.length === 0 && (edge.status === 0 || Boolean(edge.cfRay));

  return {
    domain,
    score: finalScore,
    grade: gradeFromScore(finalScore),
    cloaked,
    dns,
    edge,
    findings,
  };
}

/** Generates least-privilege Cloudflare-only + Authenticated Origin Pulls (mTLS) origin firewall config. */
export function generateOriginFirewall(
  format: FirewallFormat,
  domain: string,
  cidrs: { ipv4: readonly string[]; ipv6: readonly string[] },
): string {
  const safeDomain = normalizeDomain(domain);
  if (format === 'ufw') {
    const lines = [
      `# Origin Shield (WRK-30) — UFW Cloudflare-Only Origin Lock for ${safeDomain}`,
      'ufw default deny incoming',
      'ufw default allow outgoing',
      '# Allow HTTPS (443/tcp) strictly from official Cloudflare edge CIDRs:',
      ...cidrs.ipv4.map((c) => `ufw allow proto tcp from ${c} to any port 443 comment 'cf-edge-v4'`),
      ...cidrs.ipv6.map((c) => `ufw allow proto tcp from ${c} to any port 443 comment 'cf-edge-v6'`),
      '# Remove any broad 0.0.0.0/0 allow on 80/443 and enable Authenticated Origin Pulls (mTLS).',
      'ufw enable',
    ];
    return lines.join('\n');
  }

  if (format === 'nftables') {
    return [
      `# Origin Shield (WRK-30) — nftables Cloudflare-Only Origin Policy for ${safeDomain}`,
      'table inet origin_shield {',
      '  set cf_ipv4 {',
      '    type ipv4_addr; flags interval;',
      `    elements = { ${cidrs.ipv4.join(', ')} }`,
      '  }',
      '  set cf_ipv6 {',
      '    type ipv6_addr; flags interval;',
      `    elements = { ${cidrs.ipv6.join(', ')} }`,
      '  }',
      '  chain input {',
      '    type filter hook input priority 0; policy drop;',
      '    iif "lo" accept',
      '    ct state established,related accept',
      '    ip saddr @cf_ipv4 tcp dport 443 accept',
      '    ip6 saddr @cf_ipv6 tcp dport 443 accept',
      '  }',
      '}',
    ].join('\n');
  }

  // nginx
  return [
    `# Origin Shield (WRK-30) — Nginx Real-IP + Authenticated Origin Pulls (mTLS) for ${safeDomain}`,
    '# 1. Trust CF-Connecting-IP ONLY from verified Cloudflare edge CIDRs:',
    ...cidrs.ipv4.map((c) => `set_real_ip_from ${c};`),
    ...cidrs.ipv6.map((c) => `set_real_ip_from ${c};`),
    'real_ip_header CF-Connecting-IP;',
    'real_ip_recursive on;',
    '',
    'server {',
    '  listen 443 ssl http2;',
    `  server_name ${safeDomain};`,
    '  # 2. Enforce Cloudflare Authenticated Origin Pulls (mTLS):',
    '  ssl_client_certificate /etc/ssl/certs/cloudflare-origin-pull-ca.pem;',
    '  ssl_verify_client on;',
    '  # 3. Deny direct origin requests outside Cloudflare CIDRs:',
    ...cidrs.ipv4.slice(0, 4).map((c) => `  allow ${c};`),
    '  # ... include remaining Cloudflare CIDRs from set_real_ip_from above',
    '  deny all;',
    '}',
  ].join('\n');
}

/** Deterministically lints pasted UFW, nftables, or Nginx origin rules for WAF-bypass flaws. */
export function lintFirewallConfig(raw: string): FirewallLintReport {
  const input = raw.trim();
  if (!input) throw new UserError('Paste UFW, nftables, or Nginx rules to lint.');
  if (input.length > 8000) throw new UserError('Ruleset too large (max 8,000 characters).');

  const lines = input.split(/\r?\n/);
  const findings: FirewallLintFinding[] = [];
  let hasNginxServer = false;
  let hasMtlsVerify = false;
  let hasDefaultDeny = false;

  lines.forEach((rawLine, idx) => {
    const lineNo = idx + 1;
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) return;

    if (/\b(default\s+deny\s+incoming|policy\s+drop|deny\s+all)\b/i.test(line)) {
      hasDefaultDeny = true;
    }
    if (/\bserver\s*\{|\blisten\s+443\b|\bset_real_ip_from\b/i.test(line)) {
      hasNginxServer = true;
    }
    if (/\bssl_verify_client\s+on\b/i.test(line)) {
      hasMtlsVerify = true;
    }

    // FW-001: Broad public allow on HTTP/HTTPS bypasses Cloudflare WAF
    if (
      (/(ufw\s+allow\s+(?:80|443|http|https)\b|from\s+(?:any|0\.0\.0\.0\/0|::\/0).*port\s+(?:80|443)|tcp\s+dport\s+\{?\s*(?:80|443)\b.*accept|allow\s+all\s*;)/i.test(line)) &&
      !/set_real_ip_from|173\.245\.|104\.16\.|@cf_ipv/i.test(line)
    ) {
      findings.push({
        code: 'FW-001',
        severity: 'CRITICAL',
        line: lineNo,
        title: 'Direct public access allowed on port 80/443 (WAF bypass)',
        detail: `Line ${lineNo} opens web origin port(s) to the entire internet instead of Cloudflare edge CIDRs.`,
        fix: 'Restrict TCP/443 strictly to Cloudflare IPv4/IPv6 CIDR ranges and deny all other sources.',
      });
    }

    // FW-002: Spoofable real-IP trust
    if (/\breal_ip_header\s+X-Forwarded-For\b|\bset_real_ip_from\s+(?:0\.0\.0\.0\/0|::\/0)\b/i.test(line)) {
      findings.push({
        code: 'FW-002',
        severity: 'HIGH',
        line: lineNo,
        title: 'Spoofable client IP trust configuration',
        detail: `Line ${lineNo} trusts X-Forwarded-For or 0.0.0.0/0, letting attackers forge client IPs and evade rate limits.`,
        fix: 'Use `real_ip_header CF-Connecting-IP;` and list only official Cloudflare CIDRs in `set_real_ip_from`.',
      });
    }

    // FW-004: Plaintext HTTP origin listener
    if (/\blisten\s+80\b(?!.*return\s+301)/i.test(line) || /\bufw\s+allow\s+80\b/i.test(line)) {
      findings.push({
        code: 'FW-004',
        severity: 'MEDIUM',
        line: lineNo,
        title: 'Plaintext HTTP (port 80) exposed on origin',
        detail: `Line ${lineNo} permits unencrypted port 80 traffic to the origin.`,
        fix: 'Use Cloudflare Full (Strict) TLS and close port 80 on the origin firewall.',
      });
    }

    // FW-006: Sensitive management/DB port exposed broadly
    if (/(?:ufw\s+allow|dport)\s+.*?\b(?:22|3389|3306|5432|6379|27017)\b/i.test(line) && !/(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.64\.)/.test(line)) {
      findings.push({
        code: 'FW-006',
        severity: 'HIGH',
        line: lineNo,
        title: 'Admin or database port exposed without source restriction',
        detail: `Line ${lineNo} exposes a management/database port (SSH/RDP/DB) without restricting to a VPN/Zero Trust CIDR.`,
        fix: 'Place admin/database ports behind Cloudflare Tunnel/Access or restrict source IP to a private management CIDR.',
      });
    }
  });

  if (hasNginxServer && !hasMtlsVerify) {
    findings.push({
      code: 'FW-003',
      severity: 'HIGH',
      line: 1,
      title: 'Missing Authenticated Origin Pulls (ssl_verify_client on)',
      detail: 'Nginx config does not enforce Cloudflare mTLS client certificates on origin connections.',
      fix: 'Add `ssl_client_certificate /etc/ssl/certs/cloudflare-origin-pull-ca.pem;` and `ssl_verify_client on;`.',
    });
  }

  if (!hasDefaultDeny && lines.length >= 2) {
    findings.push({
      code: 'FW-005',
      severity: 'MEDIUM',
      line: 1,
      title: 'No explicit default-deny policy detected',
      detail: 'Snippet lacks `default deny incoming`, `policy drop`, or `deny all;`.',
      fix: 'Enforce fail-closed default deny before allowing verified Cloudflare edge CIDRs.',
    });
  }

  const order: Record<Severity, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
  const top = findings.reduce<Severity | null>((acc, f) => (!acc || order[f.severity] > order[acc] ? f.severity : acc), null);
  const risk = top === 'CRITICAL' ? 'CRITICAL' : top === 'HIGH' ? 'HIGH' : top === 'MEDIUM' ? 'MEDIUM' : top === 'LOW' ? 'LOW' : 'CLEAN';

  return { risk, findings, linesChecked: lines.length };
}

/** Builds a sanitized Markdown posture report for a domain. */
export function buildPostureMarkdown(report: CloakingReport, cidrSha256: string): string {
  const safe = (s: string) => s.replace(/[`<>]/g, '');
  const lines = [
    `# Origin Shield Posture Report — ${safe(report.domain)}`,
    '',
    `- **Cloaking Score:** ${report.score}/100 (Grade ${report.grade})`,
    `- **Edge Cloaked:** ${report.cloaked ? 'Yes' : 'No (Bypass Risk)'}`,
    `- **Cloudflare CIDR Baseline SHA-256:** \`${cidrSha256.slice(0, 16)}\``,
    `- **A Records:** ${report.dns.a.length ? report.dns.a.map(safe).join(', ') : 'none'}`,
    `- **AAAA Records:** ${report.dns.aaaa.length ? report.dns.aaaa.map(safe).join(', ') : 'none'}`,
    `- **CF-Ray Observed:** ${report.edge.cfRay ? 'Yes' : 'No'}`,
    '',
    '## Findings',
    '',
  ];
  if (report.findings.length === 0) {
    lines.push('No origin exposure or edge cloaking issues detected.');
  } else {
    for (const f of report.findings) {
      lines.push(`### [${f.severity}] ${f.code} — ${safe(f.title)}`);
      lines.push(`- **Detail:** ${safe(f.detail)}`);
      lines.push(`- **Remediation:** ${safe(f.remediation)}`);
      lines.push('');
    }
  }
  return lines.join('\n');
}

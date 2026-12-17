import { fetch } from 'sdk';
import { UserError } from './engine/validate.js';

export const DEFAULT_CF_IPV4 = [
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

export const DEFAULT_CF_IPV6 = [
  '2400:cb00::/32',
  '2606:4700::/32',
  '2803:f800::/32',
  '2405:b500::/32',
  '2405:8100::/32',
  '2a06:98c0::/29',
  '2c0f:f248::/32',
];

const PRIVATE_V4_CIDRS = [
  '10.0.0.0/8',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '100.64.0.0/10',
  '0.0.0.0/8',
];

const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const PRIVATE_SUFFIX_RE = /\.(localhost|local|internal|lan|home|corp)$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function parseIpv4(ip) {
  const m = IPV4_RE.exec(String(ip ?? '').trim());
  if (!m) return null;
  const parts = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (parts.some((n) => n < 0 || n > 255)) return null;
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

export function inIpv4Cidr(ip, cidr) {
  const [net, bitsStr] = String(cidr).split('/');
  const ipNum = parseIpv4(ip);
  const netNum = parseIpv4(net);
  const bits = Number(bitsStr);
  if (ipNum === null || netNum === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

function expandIpv6Prefix(ip) {
  const s = String(ip ?? '').trim().toLowerCase();
  if (!s.includes(':')) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (missing < 0) return null;
  const groups = [...left, ...Array(missing).fill('0'), ...right];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => parseInt(g, 16));
}

export function inIpv6Cidr(ip, cidr) {
  const [net, bitsStr] = String(cidr).split('/');
  const ipG = expandIpv6Prefix(ip);
  const netG = expandIpv6Prefix(net);
  const bits = Number(bitsStr);
  if (!ipG || !netG || !Number.isInteger(bits) || bits < 0 || bits > 128) return false;
  let rem = bits;
  for (let i = 0; i < 8 && rem > 0; i++) {
    const take = Math.min(16, rem);
    const mask = (0xffff << (16 - take)) & 0xffff;
    if ((ipG[i] & mask) !== (netG[i] & mask)) return false;
    rem -= take;
  }
  return true;
}

export function isIpLiteral(s) {
  return parseIpv4(s) !== null || expandIpv6Prefix(s) !== null;
}

export function isCloudflareIp(ip, ipv4 = DEFAULT_CF_IPV4, ipv6 = DEFAULT_CF_IPV6) {
  if (parseIpv4(ip) !== null) return ipv4.some((c) => inIpv4Cidr(ip, c));
  if (expandIpv6Prefix(ip) !== null) return ipv6.some((c) => inIpv6Cidr(ip, c));
  return false;
}

export function isPrivateIp(ip) {
  if (parseIpv4(ip) !== null) return PRIVATE_V4_CIDRS.some((c) => inIpv4Cidr(ip, c));
  const s = String(ip ?? '').toLowerCase();
  return s === '::1' || s.startsWith('fc') || s.startsWith('fd') || s.startsWith('fe80:');
}

/** Strict public domain normalizer (no URL global, fail-closed on private/internal/IP literals). */
export function normalizeDomain(raw) {
  const trimmed = String(raw ?? '').trim().toLowerCase().replace(/\.$/, '');
  if (!trimmed) throw new UserError('Provide a public domain name (e.g. example.com).');
  if (trimmed.includes('://') || trimmed.includes('/') || trimmed.includes('@') || trimmed.includes('*')) {
    throw new UserError('Enter a bare public domain name only (no URL scheme, path, wildcard, or credentials).');
  }
  if (isIpLiteral(trimmed)) throw new UserError('IP literals are not allowed. Use a public domain name.');
  if (trimmed === 'localhost' || PRIVATE_SUFFIX_RE.test(trimmed)) {
    throw new UserError('Private, loopback, or internal targets are blocked.');
  }
  if (!DOMAIN_RE.test(trimmed)) {
    throw new UserError('Invalid domain format. Expected a public hostname like app.example.com.');
  }
  return trimmed;
}

/** Deterministic FNV-1a 64-bit hex fingerprint (no TextEncoder/crypto dependency in tgcloud). */
export function fingerprintText(text) {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  const s = String(text ?? '');
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (ch + i), 0x01000193) >>> 0;
  }
  return h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0');
}

export function buildCidrBundle(ipv4 = DEFAULT_CF_IPV4, ipv6 = DEFAULT_CF_IPV6, now = Math.floor(Date.now() / 1000)) {
  const v4 = [...ipv4].sort();
  const v6 = [...ipv6].sort();
  return { ipv4: v4, ipv6: v6, fingerprint: fingerprintText(`${v4.join('\n')}\n---\n${v6.join('\n')}`), fetchedAt: now };
}

export function gradeFromScore(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

async function queryDoh(domain, type) {
  try {
    const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}`, {
      headers: { accept: 'application/dns-json' },
    });
    if (!res?.ok) return [];
    const data = await res.json();
    return (data?.Answer ?? [])
      .map((a) => String(a.data ?? '').trim().replace(/^"|"$/g, ''))
      .filter(Boolean);
  } catch {
    return [];
  }
}

export async function collectPassivePosture(domain) {
  const safe = normalizeDomain(domain);
  const [a, aaaa, cname, mx, txt, caa] = await Promise.all([
    queryDoh(safe, 'A'),
    queryDoh(safe, 'AAAA'),
    queryDoh(safe, 'CNAME'),
    queryDoh(safe, 'MX'),
    queryDoh(safe, 'TXT'),
    queryDoh(safe, 'CAA'),
  ]);

  let edge = { status: 0, cfRay: null, server: null, hsts: null };
  try {
    const res = await fetch(`https://${safe}/`, { method: 'GET' });
    if (res) {
      const h = res.headers;
      const getH = (k) => (h && typeof h.get === 'function' ? h.get(k) : h?.[k] ?? null);
      edge = {
        status: res.status ?? 0,
        cfRay: getH('cf-ray'),
        server: getH('server'),
        hsts: getH('strict-transport-security'),
      };
    }
  } catch {
    // keep status 0
  }
  return { dns: { a, aaaa, cname, mx, txt, caa }, edge };
}

export function analyzeCloaking(domain, dns, edge, cidrs = { ipv4: DEFAULT_CF_IPV4, ipv6: DEFAULT_CF_IPV6 }) {
  const findings = [];
  let score = 100;
  const resolved = [...(dns.a ?? []), ...(dns.aaaa ?? [])].filter(isIpLiteral);
  const nonCf = resolved.filter((ip) => !isCloudflareIp(ip, cidrs.ipv4, cidrs.ipv6));
  const priv = resolved.filter(isPrivateIp);

  if (resolved.length === 0) {
    score -= 20;
    findings.push({
      code: 'OS-000',
      severity: 'MEDIUM',
      title: 'No public A/AAAA records resolved',
      detail: 'Passive DoH returned no A or AAAA records.',
      remediation: 'Verify proxied DNS A/AAAA/CNAME records.',
    });
  }
  if (nonCf.length > 0) {
    score -= 40;
    findings.push({
      code: 'OS-001',
      severity: 'CRITICAL',
      title: 'Direct origin IP exposed outside Cloudflare edge CIDRs',
      detail: `${nonCf.length} IP(s) (${nonCf.slice(0, 3).join(', ')}) sit outside Cloudflare edge ranges.`,
      remediation: 'Proxy through Cloudflare, rotate exposed origin IP, and lock TCP/443 to Cloudflare CIDRs + mTLS.',
    });
  }
  if (priv.length > 0) {
    score -= 15;
    findings.push({
      code: 'OS-002',
      severity: 'HIGH',
      title: 'Private/RFC1918 IP published in public DNS',
      detail: `Public DNS returned private address(es): ${priv.join(', ')}.`,
      remediation: 'Remove internal addresses from public DNS.',
    });
  }

  for (const spf of (dns.txt ?? []).filter((t) => t.toLowerCase().startsWith('v=spf1'))) {
    const leaked = [];
    for (const m of spf.matchAll(/\bip[46]:([^\s]+)/gi)) {
      const ip = m[1].split('/')[0];
      if (isIpLiteral(ip) && !isCloudflareIp(ip, cidrs.ipv4, cidrs.ipv6)) leaked.push(m[1]);
    }
    if (leaked.length > 0) {
      score -= 20;
      findings.push({
        code: 'OS-003',
        severity: 'HIGH',
        title: 'SPF record leaks non-edge origin IP block(s)',
        detail: `SPF includes ${leaked.slice(0, 3).join(', ')} which can expose the web origin.`,
        remediation: 'Route mail via a dedicated mail provider separate from the web origin IP.',
      });
    }
    if (/\s\+all\b/i.test(spf)) {
      score -= 15;
      findings.push({
        code: 'OS-004',
        severity: 'HIGH',
        title: 'Permissive SPF +all policy',
        detail: 'SPF permits any sender (+all).',
        remediation: 'Change +all to -all or ~all.',
      });
    }
  }

  const apexMx = (dns.mx ?? []).filter((m) => {
    const host = m.split(/\s+/).pop()?.toLowerCase().replace(/\.$/, '') ?? '';
    return host === domain || host === `mail.${domain}`;
  });
  if (apexMx.length > 0) {
    score -= 10;
    findings.push({
      code: 'OS-005',
      severity: 'MEDIUM',
      title: 'MX points to apex or same-zone mail host',
      detail: `MX (${apexMx[0]}) may co-locate with the unproxied web origin.`,
      remediation: 'Isolate mail servers from the web origin IP.',
    });
  }
  if ((edge?.status ?? 0) > 0 && !edge?.cfRay) {
    score -= 15;
    findings.push({
      code: 'OS-006',
      severity: 'HIGH',
      title: 'Missing Cloudflare edge signal (CF-Ray)',
      detail: `HTTP ${edge.status} response lacked CF-Ray.`,
      remediation: 'Ensure all web traffic passes through Cloudflare edge proxy.',
    });
  }
  if ((edge?.status ?? 0) > 0 && !edge?.hsts) {
    score -= 10;
    findings.push({
      code: 'OS-007',
      severity: 'MEDIUM',
      title: 'Missing Strict-Transport-Security (HSTS)',
      detail: 'No HSTS header observed.',
      remediation: 'Enable HSTS (max-age=31536000; includeSubDomains).',
    });
  }
  if ((dns.caa ?? []).length === 0) {
    score -= 5;
    findings.push({
      code: 'OS-008',
      severity: 'LOW',
      title: 'No DNS CAA record configured',
      detail: 'No CAA restriction on certificate issuance.',
      remediation: 'Publish CAA records for authorized CAs.',
    });
  }

  const finalScore = Math.max(0, Math.min(100, score));
  const cloaked = resolved.length > 0 && nonCf.length === 0 && ((edge?.status ?? 0) === 0 || Boolean(edge?.cfRay));
  return { domain, score: finalScore, grade: gradeFromScore(finalScore), cloaked, dns, edge, findings };
}

export function generateOriginFirewall(format, domain, cidrs = { ipv4: DEFAULT_CF_IPV4, ipv6: DEFAULT_CF_IPV6 }) {
  const safe = normalizeDomain(domain);
  if (format === 'ufw') {
    return [
      `# Origin Shield (WRK-30) — UFW Cloudflare-Only Lock for ${safe}`,
      'ufw default deny incoming',
      'ufw default allow outgoing',
      ...cidrs.ipv4.map((c) => `ufw allow proto tcp from ${c} to any port 443 comment 'cf-edge-v4'`),
      ...cidrs.ipv6.map((c) => `ufw allow proto tcp from ${c} to any port 443 comment 'cf-edge-v6'`),
      'ufw enable',
    ].join('\n');
  }
  if (format === 'nftables') {
    return [
      `# Origin Shield (WRK-30) — nftables Cloudflare-Only Policy for ${safe}`,
      'table inet origin_shield {',
      `  set cf_ipv4 { type ipv4_addr; flags interval; elements = { ${cidrs.ipv4.join(', ')} } }`,
      `  set cf_ipv6 { type ipv6_addr; flags interval; elements = { ${cidrs.ipv6.join(', ')} } }`,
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
  return [
    `# Origin Shield (WRK-30) — Nginx Real-IP + mTLS for ${safe}`,
    ...cidrs.ipv4.map((c) => `set_real_ip_from ${c};`),
    ...cidrs.ipv6.map((c) => `set_real_ip_from ${c};`),
    'real_ip_header CF-Connecting-IP;',
    'real_ip_recursive on;',
    'server {',
    '  listen 443 ssl http2;',
    `  server_name ${safe};`,
    '  ssl_client_certificate /etc/ssl/certs/cloudflare-origin-pull-ca.pem;',
    '  ssl_verify_client on;',
    '  deny all;',
    '}',
  ].join('\n');
}

export function lintFirewallConfig(raw) {
  const input = String(raw ?? '').trim();
  if (!input) throw new UserError('Paste UFW, nftables, or Nginx rules to lint.');
  if (input.length > 8000) throw new UserError('Ruleset too large (max 8,000 characters).');
  const lines = input.split(/\r?\n/);
  const findings = [];
  let hasNginx = false;
  let hasMtls = false;
  let hasDeny = false;

  lines.forEach((rawLine, idx) => {
    const lineNo = idx + 1;
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) return;
    if (/\b(default\s+deny\s+incoming|policy\s+drop|deny\s+all)\b/i.test(line)) hasDeny = true;
    if (/\bserver\s*\{|\blisten\s+443\b|\bset_real_ip_from\b/i.test(line)) hasNginx = true;
    if (/\bssl_verify_client\s+on\b/i.test(line)) hasMtls = true;

    if (
      (/(ufw\s+allow\s+(?:80|443|http|https)\b|from\s+(?:any|0\.0\.0\.0\/0|::\/0).*port\s+(?:80|443)|tcp\s+dport\s+\{?\s*(?:80|443)\b.*accept|allow\s+all\s*;)/i.test(line)) &&
      !/set_real_ip_from|173\.245\.|104\.16\.|@cf_ipv/i.test(line)
    ) {
      findings.push({
        code: 'FW-001',
        severity: 'CRITICAL',
        line: lineNo,
        title: 'Direct public access allowed on port 80/443 (WAF bypass)',
        detail: `Line ${lineNo} opens web origin port(s) globally instead of Cloudflare CIDRs.`,
        fix: 'Allow TCP/443 strictly from Cloudflare edge CIDR ranges.',
      });
    }
    if (/\breal_ip_header\s+X-Forwarded-For\b|\bset_real_ip_from\s+(?:0\.0\.0\.0\/0|::\/0)\b/i.test(line)) {
      findings.push({
        code: 'FW-002',
        severity: 'HIGH',
        line: lineNo,
        title: 'Spoofable client IP trust configuration',
        detail: `Line ${lineNo} trusts X-Forwarded-For or 0.0.0.0/0.`,
        fix: 'Use `real_ip_header CF-Connecting-IP;` with Cloudflare CIDRs only.',
      });
    }
    if (/\blisten\s+80\b(?!.*return\s+301)/i.test(line) || /\bufw\s+allow\s+80\b/i.test(line)) {
      findings.push({
        code: 'FW-004',
        severity: 'MEDIUM',
        line: lineNo,
        title: 'Plaintext HTTP (port 80) exposed on origin',
        detail: `Line ${lineNo} allows unencrypted HTTP to the origin.`,
        fix: 'Enforce Full (Strict) TLS and close port 80.',
      });
    }
    if (/(?:ufw\s+allow|dport)\s+.*?\b(?:22|3389|3306|5432|6379|27017)\b/i.test(line) && !/(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.64\.)/.test(line)) {
      findings.push({
        code: 'FW-006',
        severity: 'HIGH',
        line: lineNo,
        title: 'Admin or database port exposed globally',
        detail: `Line ${lineNo} exposes SSH/RDP/DB port without a private CIDR restriction.`,
        fix: 'Place behind Cloudflare Tunnel/Access or a private management CIDR.',
      });
    }
  });

  if (hasNginx && !hasMtls) {
    findings.push({
      code: 'FW-003',
      severity: 'HIGH',
      line: 1,
      title: 'Missing Authenticated Origin Pulls (ssl_verify_client on)',
      detail: 'Nginx origin does not verify Cloudflare mTLS client certificates.',
      fix: 'Enable `ssl_verify_client on;` with Cloudflare Origin Pull CA.',
    });
  }
  if (!hasDeny && lines.length >= 2) {
    findings.push({
      code: 'FW-005',
      severity: 'MEDIUM',
      line: 1,
      title: 'No explicit default-deny policy detected',
      detail: 'Snippet lacks `default deny incoming`, `policy drop`, or `deny all;`.',
      fix: 'Add fail-closed default deny.',
    });
  }

  const order = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
  const top = findings.reduce((acc, f) => (!acc || order[f.severity] > order[acc] ? f.severity : acc), null);
  return { risk: top ?? 'CLEAN', findings, linesChecked: lines.length };
}

export function buildPostureMarkdown(report, fingerprint) {
  const safe = (s) => String(s ?? '').replace(/[`<>]/g, '');
  const lines = [
    `# Origin Shield Posture Report — ${safe(report.domain)}`,
    '',
    `- **Cloaking Score:** ${report.score}/100 (Grade ${report.grade})`,
    `- **Edge Cloaked:** ${report.cloaked ? 'Yes' : 'No (Bypass Risk)'}`,
    `- **CIDR Fingerprint:** \`${safe(fingerprint)}\``,
    '',
    '## Findings',
    '',
  ];
  if (!report.findings?.length) {
    lines.push('No origin exposure or cloaking issues detected.');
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

/**
 * Pure logic of FW Patch Triage on Telegram Serverless: the same rules as the Workers half
 * (bots/fw-patch-triage/workers/triage.ts). Serverless can import only files inside tgcloud/, so it is a copy.
 */
import { escapeHtml } from './engine/format.js';
import { UserError } from './engine/validate.js';

export const VENDORS = {
  fortinet: { label: 'Fortinet (FortiOS, FortiProxy, FortiWeb…)', kev: ['fortinet'] },
  paloalto: { label: 'Palo Alto Networks (PAN-OS)', kev: ['palo alto networks'] },
  sonicwall: { label: 'SonicWall (SonicOS, SMA)', kev: ['sonicwall'] },
  sophos: { label: 'Sophos (SFOS, XG, UTM)', kev: ['sophos'] },
  checkpoint: { label: 'Check Point (Quantum, Gaia)', kev: ['check point'] },
  cisco: { label: 'Cisco (ASA, Firepower / FTD)', kev: ['cisco'], product: /\b(asa|adaptive security|firepower|ftd|secure firewall)\b/i },
  juniper: { label: 'Juniper (Junos SRX)', kev: ['juniper'], product: /\b(junos|srx)\b/i },
  zyxel: { label: 'Zyxel (USG, ATP, ZyWALL)', kev: ['zyxel'] },
  watchguard: { label: 'WatchGuard (Firebox, Fireware)', kev: ['watchguard'] },
  pfsense: { label: 'Netgate pfSense', kev: ['netgate', 'pfsense'] },
  opnsense: { label: 'Deciso OPNsense', kev: ['deciso', 'opnsense'] },
  ivanti: { label: 'Ivanti (Connect Secure VPN gateway)', kev: ['ivanti', 'pulse secure'], product: /\b(connect secure|pulse connect|policy secure)\b/i },
};

/** The only two URLs this bot fetches (security rule 8): nothing a user types becomes a URL. */
export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const nvdUrl = (cveId) => `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`;

export const CVE_RE = /^CVE-\d{4}-\d{4,7}$/;
export const ASSET_ID_RE = /^[a-z0-9]{6,12}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

export const STATUS_CODE = { o: 'open', a: 'ack', p: 'patched', n: 'na' };
export const STATUS_ICON = { open: '🔴', ack: '👀', patched: '✅', na: '🚫' };
export const DEFAULT_MIN_CVSS = 7.0;

export function vendorKeyOf(vendorProject, product) {
  const v = String(vendorProject ?? '').trim().toLowerCase();
  for (const [key, spec] of Object.entries(VENDORS)) {
    if (!spec.kev.includes(v)) continue;
    if (spec.product && !spec.product.test(String(product ?? ''))) return null;
    return key;
  }
  return null;
}

/** Feed text is untrusted: every field is type-checked, trimmed and capped. */
export function parseKevFirewall(data, limit = 40) {
  const list = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
  const out = [];
  for (const raw of list) {
    const cveId = String(raw?.cveID ?? '').trim();
    if (!CVE_RE.test(cveId)) continue;
    const product = String(raw.product ?? '').slice(0, 80);
    const vendor = vendorKeyOf(raw.vendorProject, product);
    if (!vendor) continue;
    const added = String(raw.dateAdded ?? '');
    const dueDate = String(raw.dueDate ?? '');
    out.push({
      cveId,
      vendor,
      product,
      title: String(raw.vulnerabilityName || raw.shortDescription || cveId).slice(0, 180),
      added: DATE_RE.test(added) ? added : '',
      dueDate: DATE_RE.test(dueDate) ? dueDate : '',
      ransomware: String(raw.knownRansomwareCampaignUse ?? '').toLowerCase() === 'known' ? 1 : 0,
    });
  }
  out.sort((a, b) => b.added.localeCompare(a.added) || b.cveId.localeCompare(a.cveId));
  return out.slice(0, limit);
}

const norm = (s) => String(s ?? '').toLowerCase().replace(/[^a-z0-9]/g, '');

export function matches(asset, adv) {
  if (asset.vendor !== adv.vendor) return false;
  const a = norm(asset.product);
  const b = norm(adv.product);
  return !!a && !!b && (b.includes(a) || a.includes(b));
}

export function parseAssetArgs(args) {
  const parts = String(args ?? '').trim().split(/\s+/).filter(Boolean);
  if (parts.length < 2) throw new UserError('Usage: /addasset <vendor> <product> [version] [label]. See /vendors.');
  const vendor = parts[0].toLowerCase();
  if (!Object.hasOwn(VENDORS, vendor)) throw new UserError(`Unknown vendor "${vendor.slice(0, 20)}". See /vendors.`);
  const product = parts[1];
  if (!/^[A-Za-z0-9][A-Za-z0-9._+-]{1,39}$/.test(product)) throw new UserError('Product must be 2–40 letters, digits or . _ + -');
  const version = parts[2] ?? '';
  if (version && !/^[A-Za-z0-9][A-Za-z0-9._()-]{0,23}$/.test(version)) throw new UserError('Version must be up to 24 letters, digits or . _ - ( )');
  const label = parts.slice(3).join(' ');
  if (label.length > 40) throw new UserError('Label must be at most 40 characters.');
  return { vendor, product, version, label };
}

export function parseThreshold(raw) {
  const s = String(raw ?? '').trim();
  const n = Number(s);
  if (!s || !Number.isFinite(n) || n < 0 || n > 10) throw new UserError('CVSS threshold must be between 0.0 and 10.0.');
  return Math.round(n * 10) / 10;
}

export function parseStatusCallback(rest) {
  const m = /^([oapn]):([a-z0-9]{6,12}):(CVE-\d{4}-\d{4,7})$/.exec(String(rest ?? ''));
  return m ? { status: STATUS_CODE[m[1]], findingId: `${m[2]}:${m[3]}` } : null;
}

export function cvssFromNvd(data) {
  const metrics = data?.vulnerabilities?.[0]?.cve?.metrics;
  if (!metrics) return null;
  for (const key of ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30']) {
    const list = metrics[key];
    if (!Array.isArray(list)) continue;
    const scores = list.map((m) => Number(m?.cvssData?.baseScore)).filter((n) => Number.isFinite(n) && n >= 0 && n <= 10);
    if (scores.length) return Math.max(...scores);
  }
  return null;
}

/** Unknown score counts as critical: everything in KEV is already exploited in the wild. */
export const passesThreshold = (cvss, min) => cvss === null || cvss === undefined || cvss >= min;

/** Not a secret, only a row id: Serverless documents no crypto API. */
export const newId = (len = 9) => Array.from({ length: len }, () => Math.floor(Math.random() * 36).toString(36)).join('');

export const today = () => new Date().toISOString().slice(0, 10);

export function daysUntil(dueDate, now = Date.now()) {
  if (!DATE_RE.test(String(dueDate ?? ''))) return null;
  return Math.floor((Date.parse(`${dueDate}T00:00:00Z`) - now) / 86_400_000);
}

const score = (cvss) => (cvss === null || cvss === undefined ? 'KEV' : `CVSS ${Number(cvss).toFixed(1)}`);

export const assetName = (a) => escapeHtml([a.product, a.version, a.label && `(${a.label})`].filter(Boolean).join(' '));

export function advisoryText(a) {
  return (
    `<b>${escapeHtml(a.cveId)}</b> · ${escapeHtml(a.product)} (${score(a.cvss)})${a.ransomware ? ' · 💀 ransomware' : ''}\n` +
    `${escapeHtml(a.title)}${a.dueDate ? `\nCISA due date: ${escapeHtml(a.dueDate)}` : ''}\n` +
    `<a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(a.cveId)}">NVD</a>`
  );
}

/** One finding with its asset and advisory (`{ finding, asset, adv }`). */
export function findingLine({ finding, asset, adv }) {
  const d = daysUntil(adv.dueDate);
  const due = d === null ? '' : d < 0 ? ` · ⏰ ${-d}d overdue` : ` · due in ${d}d`;
  return `${STATUS_ICON[finding.status]} <b>${escapeHtml(adv.cveId)}</b> · ${assetName(asset)} · ${score(adv.cvss)}${due}` +
    `${adv.ransomware ? ' 💀' : ''}\n   ${escapeHtml(adv.title)}`;
}

export const triageButtons = (findingId) => [
  { text: '👀 Ack', data: `fws:a:${findingId}` },
  { text: '✅ Patched', data: `fws:p:${findingId}` },
  { text: '🚫 N/A', data: `fws:n:${findingId}` },
];

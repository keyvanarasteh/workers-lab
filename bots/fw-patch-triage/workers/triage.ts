/**
 * Pure logic of FW Patch Triage: which vendors we follow, how a CISA KEV entry becomes a firewall
 * advisory, how an advisory matches an inventory asset, and how a CVSS score is read from NVD.
 * No bindings here, so every function is unit-tested directly.
 */
import { isPublicTarget, UserError } from '@workers-lab/engine';

export interface Advisory {
  cveId: string;
  vendor: string;
  product: string;
  title: string;
  added: string;
  dueDate: string;
  ransomware: boolean;
}

export interface Asset {
  vendor: string;
  product: string;
}

/**
 * The vendor allow-list. `kev` is the KEV `vendorProject` value (case-insensitive); `product`, when set,
 * keeps only firewall products of vendors that ship many other things (Cisco routers, Juniper switches…).
 */
export const VENDORS: Record<string, { label: string; kev: string[]; product?: RegExp }> = {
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

export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const NVD_HOST = 'services.nvd.nist.gov';
/** Hosts this bot may ever fetch (security rule 8): nothing a user types becomes a URL. */
export const FETCH_ALLOW_LIST = new Set(['www.cisa.gov', NVD_HOST]);

export const STATUSES = ['open', 'ack', 'patched', 'na'] as const;
export type Status = (typeof STATUSES)[number];
export const STATUS_CODE: Record<string, Status> = { o: 'open', a: 'ack', p: 'patched', n: 'na' };

export const CVE_RE = /^CVE-\d{4}-\d{4,7}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/** Map a KEV vendorProject + product to one of our vendor keys, or null when it is not a firewall we follow. */
export function vendorKeyOf(vendorProject: string, product: string): string | null {
  const v = vendorProject.trim().toLowerCase();
  for (const [key, spec] of Object.entries(VENDORS)) {
    if (!spec.kev.includes(v)) continue;
    if (spec.product && !spec.product.test(product)) return null;
    return key;
  }
  return null;
}

/** Feed text is untrusted: every field is type-checked, trimmed and capped before it is stored. */
export function parseKevFirewall(data: unknown, limit = 40): Advisory[] {
  const list = (data as { vulnerabilities?: unknown })?.vulnerabilities;
  if (!Array.isArray(list)) return [];
  const out: Advisory[] = [];
  for (const raw of list as Record<string, unknown>[]) {
    const cveId = String(raw?.cveID ?? '').trim();
    if (!CVE_RE.test(cveId)) continue;
    const product = String(raw.product ?? '').slice(0, 80);
    const vendor = vendorKeyOf(String(raw.vendorProject ?? ''), product);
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
      ransomware: String(raw.knownRansomwareCampaignUse ?? '').toLowerCase() === 'known',
    });
  }
  out.sort((a, b) => b.added.localeCompare(a.added) || b.cveId.localeCompare(a.cveId));
  return out.slice(0, limit);
}

const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '');

/** Same vendor, and the asset's product name is part of the advisory's product (or the other way round). */
export function matches(asset: Asset, adv: Pick<Advisory, 'vendor' | 'product'>): boolean {
  if (asset.vendor !== adv.vendor) return false;
  const a = norm(asset.product);
  const b = norm(adv.product);
  if (!a || !b) return false;
  return b.includes(a) || a.includes(b);
}

export interface AssetInput { vendor: string; product: string; version: string; label: string }

/** `/addasset <vendor> <product> [version] [label…]` — closed grammar, everything else is refused. */
export function parseAssetArgs(args: string): AssetInput {
  const parts = args.trim().split(/\s+/).filter(Boolean);
  const usage = 'Usage: /addasset <vendor> <product> [version] [label]. See /vendors.';
  if (parts.length < 2) throw new UserError(usage);
  const vendor = parts[0]!.toLowerCase();
  if (!Object.hasOwn(VENDORS, vendor)) throw new UserError(`Unknown vendor "${vendor.slice(0, 20)}". See /vendors.`);
  const product = parts[1]!;
  if (!/^[A-Za-z0-9][A-Za-z0-9._+-]{1,39}$/.test(product)) throw new UserError('Product must be 2–40 letters, digits or . _ + -');
  const version = parts[2] ?? '';
  if (version && !/^[A-Za-z0-9][A-Za-z0-9._()-]{0,23}$/.test(version)) throw new UserError('Version must be up to 24 letters, digits or . _ - ( )');
  const label = parts.slice(3).join(' ');
  if (label.length > 40) throw new UserError('Label must be at most 40 characters.');
  return { vendor, product, version, label };
}

export function parseThreshold(raw: string): number {
  const s = raw.trim();
  const n = Number(s);
  if (!s || !Number.isFinite(n) || n < 0 || n > 10) throw new UserError('CVSS threshold must be between 0.0 and 10.0.');
  return Math.round(n * 10) / 10;
}

/** Asset ids are short random strings, so a finding id `<asset>:<cve>` fits in a 64-byte callback. */
export function newAssetId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(5));
  return Array.from(bytes, (b) => (b % 36).toString(36)).join('') + Date.now().toString(36).slice(-3);
}

export const ASSET_ID_RE = /^[a-z0-9]{6,12}$/;

/** `fws:<code>:<assetId>:<CVE>` → validated parts, or null (fail closed on anything else). */
export function parseStatusCallback(rest: string): { status: Status; findingId: string } | null {
  const m = /^([oapn]):([a-z0-9]{6,12}):(CVE-\d{4}-\d{4,7})$/.exec(rest);
  if (!m) return null;
  return { status: STATUS_CODE[m[1]!]!, findingId: `${m[2]}:${m[3]}` };
}

/** Days until (negative: since) a KEV remediation due date. */
export function daysUntil(dueDate: string, now = Date.now()): number | null {
  if (!DATE_RE.test(dueDate)) return null;
  return Math.floor((Date.parse(`${dueDate}T00:00:00Z`) - now) / 86_400_000);
}

/** Highest CVSS base score in an NVD 2.0 answer (v4.0, then v3.1, v3.0), or null. */
export function cvssFromNvd(data: unknown): number | null {
  const vuln = (data as { vulnerabilities?: { cve?: { metrics?: Record<string, unknown> } }[] })?.vulnerabilities?.[0];
  const metrics = vuln?.cve?.metrics;
  if (!metrics) return null;
  for (const key of ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30']) {
    const list = metrics[key];
    if (!Array.isArray(list)) continue;
    const scores = list
      .map((m) => Number((m as { cvssData?: { baseScore?: unknown } })?.cvssData?.baseScore))
      .filter((n) => Number.isFinite(n) && n >= 0 && n <= 10);
    if (scores.length) return Math.max(...scores);
  }
  return null;
}

export function nvdUrl(cveId: string): string {
  return `https://${NVD_HOST}/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`;
}

/** Fetch a fixed, allow-listed URL; anything else is refused before the request is made. */
export function allowedFetchTarget(url: string): boolean {
  if (!isPublicTarget(url)) return false;
  try {
    const u = new URL(url);
    return u.protocol === 'https:' && FETCH_ALLOW_LIST.has(u.hostname);
  } catch {
    return false;
  }
}

/** CVSS from NVD. NVD's public limit is 5 requests in 30 s, so a refusal just leaves the score unknown. */
export async function fetchCvss(cveId: string): Promise<number | null> {
  if (!CVE_RE.test(cveId)) return null;
  const url = nvdUrl(cveId);
  if (!allowedFetchTarget(url)) return null;
  try {
    const res = await fetch(url, { headers: { 'user-agent': 'workers-lab-fw-patch-triage/1.0' } });
    if (!res.ok) return null;
    return cvssFromNvd(await res.json());
  } catch {
    return null;
  }
}

export async function fetchKev(): Promise<Advisory[]> {
  if (!allowedFetchTarget(KEV_URL)) return [];
  const res = await fetch(KEV_URL, { headers: { 'user-agent': 'workers-lab-fw-patch-triage/1.0' } });
  if (!res.ok) return [];
  return parseKevFirewall(await res.json());
}

/** Unknown score counts as critical: everything in KEV is already exploited in the wild. */
export const passesThreshold = (cvss: number | null, min: number) => cvss === null || cvss >= min;

export const STATUS_ICON: Record<Status, string> = { open: '🔴', ack: '👀', patched: '✅', na: '🚫' };

import { escapeHtml } from './engine/format.js';

export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const RCE_RE = /\b(remote\s+code\s+execution|rce|command\s+injection|arbitrary\s+code\s+execution|deserialization)\b/i;

/** The newest RCE entries of the CISA KEV catalog. Feed text is untrusted data. */
export function parseKev(data, limit = 15) {
  return (Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [])
    .filter((v) => v.cveID && RCE_RE.test(`${v.vulnerabilityName ?? ''} ${v.shortDescription ?? ''}`))
    .sort((a, b) => String(b.dateAdded ?? '').localeCompare(String(a.dateAdded ?? '')))
    .slice(0, limit)
    .map((v) => ({
      id: String(v.cveID),
      title: String(v.vulnerabilityName || v.cveID).slice(0, 180),
      cvss: 9.8, // KEV carries no score: everything actively exploited counts as critical
      url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cveID)}`,
      added: String(v.dateAdded ?? ''),
    }));
}

export function advisoryText(a) {
  return `<b>${escapeHtml(a.id)}</b> (CISA KEV, CVSS ${a.cvss})\n${escapeHtml(a.title)}\n<a href="${escapeHtml(a.url)}">NVD</a>`;
}

export function parseMinCvss(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return 9.0;
  const n = Number(s);
  return Number.isFinite(n) && n >= 0 && n <= 10 ? Math.round(n * 10) / 10 : null;
}

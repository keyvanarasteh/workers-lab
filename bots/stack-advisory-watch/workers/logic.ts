/**
 * stack-advisory-watch: scope check, advisory parsing and relevance ranking, kept apart from Telegram so
 * they can be tested on a real SQLite. Passive only: the bot reads public advisory databases
 * (OSV.dev, CISA KEV) and never sends a single packet to an engagement's assets.
 */
import { inCidr, isPublicTarget, parseIp, UserError } from '@workers-lab/engine';

export const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch';
export const OSV_VULN_URL = 'https://api.osv.dev/v1/vulns/';
export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
/** The only hosts this bot ever fetches (security rule 8 + MYO062 rule 2). */
export const FEED_HOSTS = ['api.osv.dev', 'www.cisa.gov'];
export const KEEP_SEC = 90 * 86_400;
export const SCAN_COOLDOWN_SEC = 10 * 60;
export const MAX_STACK = 200;

export const ECOSYSTEMS = ['npm', 'PyPI', 'Go', 'Maven', 'crates.io', 'Packagist', 'RubyGems', 'NuGet', 'Hex', 'Pub'] as const;

export type Severity = 'CRITICAL' | 'HIGH' | 'MODERATE' | 'LOW' | 'UNKNOWN';

export interface Component {
  id: number;
  engagement: string;
  asset: string;
  ecosystem: string;
  package: string;
  version: string;
  tier: number;
}

export interface Finding {
  rowid: number;
  engagement: string;
  component_id: number;
  vuln_id: string;
  aliases: string;
  summary: string;
  severity: Severity;
  kev: number;
  poc: number;
  score: number;
  status: 'new' | 'ack' | 'ignored' | 'fixed';
  first_seen: number;
  updated_at: number;
}

// ---------------------------------------------------------------- input

const SLUG_RE = /^[a-z0-9][a-z0-9-]{1,31}$/;
const DOMAIN_RE = /^(?=.{3,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const PKG_RE = /^[A-Za-z0-9@._/:+-]{1,128}$/;
const VER_RE = /^[A-Za-z0-9.+_~:-]{1,64}$/;

export function parseSlug(raw: string | undefined): string {
  const s = (raw ?? '').trim().toLowerCase();
  if (!SLUG_RE.test(s)) throw new UserError('Engagement slugs are 2–32 characters: a–z, 0–9 and -.');
  return s;
}

/** A scope entry: a domain (covers its subdomains) or a CIDR. The bot never contacts them; scope gates what may be watched. */
export function parseScopeEntry(raw: string | undefined): { kind: 'domain' | 'cidr'; value: string } {
  const s = (raw ?? '').trim().toLowerCase();
  if (/^[0-9a-f:.]+\/\d{1,3}$/.test(s)) {
    const [ip, bits] = s.split('/');
    const parsed = parseIp(ip ?? '');
    const n = Number(bits);
    const max = parsed?.v === 4 ? 32 : 128;
    if (!parsed || !Number.isInteger(n) || n < (parsed.v === 4 ? 16 : 32) || n > max) {
      throw new UserError('CIDR must be a valid IPv4 /16–/32 or IPv6 /32–/128.');
    }
    return { kind: 'cidr', value: `${ip}/${n}` };
  }
  if (!DOMAIN_RE.test(s)) throw new UserError('Scope entries are a domain (example.com) or a CIDR (203.0.113.0/24).');
  return { kind: 'domain', value: s };
}

/** Scope first (MYO062 rule 1): a host is in scope only if an entry covers it. Empty scope = nothing is. */
export function inScope(asset: string, scope: { kind: string; value: string }[]): boolean {
  const a = asset.trim().toLowerCase();
  if (!a) return false;
  const ip = parseIp(a);
  return scope.some((s) => (s.kind === 'cidr' ? ip !== null && inCidr(a, s.value) : !ip && (a === s.value || a.endsWith(`.${s.value}`))));
}

export function parseStackArgs(args: string[]): { asset: string; ecosystem: string; pkg: string; version: string; tier: number } {
  const [asset, eco, pkg, version, tierRaw] = args;
  const host = (asset ?? '').trim().toLowerCase();
  if (!host || (!DOMAIN_RE.test(host) && !parseIp(host))) throw new UserError('Asset must be a host name or an IP address.');
  const ecosystem = ECOSYSTEMS.find((e) => e.toLowerCase() === (eco ?? '').toLowerCase());
  if (!ecosystem) throw new UserError(`Ecosystem must be one of: ${ECOSYSTEMS.join(', ')}.`);
  if (!PKG_RE.test(pkg ?? '')) throw new UserError('Package name: 1–128 characters, no spaces.');
  if (!VER_RE.test(version ?? '')) throw new UserError('Version: 1–64 characters, e.g. 4.17.1');
  const tier = tierRaw === undefined ? 2 : Number(tierRaw);
  if (![1, 2, 3].includes(tier)) throw new UserError('Tier is 1 (crown jewel), 2 (default) or 3 (low value).');
  return { asset: host, ecosystem, pkg: pkg!, version: version!, tier };
}

export const isFeedUrl = (url: string) => {
  try {
    return isPublicTarget(url) && FEED_HOSTS.includes(new URL(url).hostname) && url.startsWith('https://');
  } catch {
    return false;
  }
};

// ---------------------------------------------------------------- CVSS 3.x base score

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

const roundUp = (x: number) => {
  const i = Math.round(x * 100_000);
  return i % 10_000 === 0 ? i / 100_000 : (Math.floor(i / 10_000) + 1) / 10;
};

/** CVSS v3.0/3.1 base score from a vector string; null when it is not a complete v3 vector. */
export function cvss3Score(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const m: Record<string, string> = {};
  for (const part of vector.split('/').slice(1)) {
    const [k, v] = part.split(':');
    if (k && v) m[k] = v;
  }
  const av = W.AV[m.AV as keyof typeof W.AV];
  const ac = W.AC[m.AC as keyof typeof W.AC];
  const ui = W.UI[m.UI as keyof typeof W.UI];
  const c = W.CIA[m.C as keyof typeof W.CIA];
  const i = W.CIA[m.I as keyof typeof W.CIA];
  const a = W.CIA[m.A as keyof typeof W.CIA];
  const changed = m.S === 'C';
  if (m.S !== 'U' && m.S !== 'C') return null;
  const pr = m.PR === 'N' ? 0.85 : m.PR === 'L' ? (changed ? 0.68 : 0.62) : m.PR === 'H' ? (changed ? 0.5 : 0.27) : undefined;
  if ([av, ac, ui, c, i, a, pr].some((x) => x === undefined)) return null;
  const iss = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const expl = 8.22 * av! * ac! * pr! * ui!;
  if (impact <= 0) return 0;
  return roundUp(Math.min((changed ? 1.08 : 1) * (impact + expl), 10));
}

export function severityOf(score: number | null): Severity {
  if (score === null) return 'UNKNOWN';
  if (score >= 9) return 'CRITICAL';
  if (score >= 7) return 'HIGH';
  if (score >= 4) return 'MODERATE';
  return score > 0 ? 'LOW' : 'UNKNOWN';
}

// ---------------------------------------------------------------- OSV records

export interface Advisory {
  id: string;
  aliases: string[];
  summary: string;
  severity: Severity;
  poc: boolean;
}

const POC_RE = /exploit-db\.com|packetstormsecurity|\/poc\b|[-_/]poc[-_/]|proof[-_ ]of[-_ ]concept|\/exploits?\//i;

/** Untrusted JSON from OSV → the few fields we keep, length-capped. */
export function parseOsvVuln(raw: unknown): Advisory | null {
  const o = (raw ?? {}) as Record<string, unknown>;
  const id = typeof o.id === 'string' && /^[A-Za-z0-9._:-]{3,64}$/.test(o.id) ? o.id : null;
  if (!id) return null;
  const aliases = Array.isArray(o.aliases) ? o.aliases.filter((a): a is string => typeof a === 'string' && a.length < 64).slice(0, 10) : [];
  const text = (typeof o.summary === 'string' && o.summary) || (typeof o.details === 'string' ? o.details : '') || id;
  const dbSev = String((o.database_specific as Record<string, unknown> | undefined)?.severity ?? '').toUpperCase();
  let severity: Severity = (['CRITICAL', 'HIGH', 'MODERATE', 'LOW'] as const).find((s) => s === (dbSev === 'MEDIUM' ? 'MODERATE' : dbSev)) ?? 'UNKNOWN';
  if (severity === 'UNKNOWN' && Array.isArray(o.severity)) {
    for (const s of o.severity as { type?: string; score?: string }[]) {
      const sc = typeof s?.score === 'string' ? cvss3Score(s.score) : null;
      if (sc !== null) { severity = severityOf(sc); break; }
    }
  }
  const refs = Array.isArray(o.references) ? (o.references as { type?: string; url?: string }[]) : [];
  const poc = refs.some((r) => r?.type === 'EVIDENCE' || (typeof r?.url === 'string' && POC_RE.test(r.url)));
  return { id, aliases, summary: text.replace(/\s+/g, ' ').trim().slice(0, 200), severity, poc };
}

/** OSV querybatch answer → for each query index, the vulnerability ids. */
export function parseBatch(raw: unknown, count: number): string[][] {
  const results = Array.isArray((raw as { results?: unknown })?.results) ? (raw as { results: unknown[] }).results : [];
  return Array.from({ length: count }, (_, i) => {
    const vulns = (results[i] as { vulns?: { id?: unknown }[] } | undefined)?.vulns;
    return Array.isArray(vulns) ? vulns.map((v) => v?.id).filter((x): x is string => typeof x === 'string' && x.length < 64).slice(0, 50) : [];
  });
}

export function parseKevIds(raw: unknown): { cve: string; added: string }[] {
  const list = (raw as { vulnerabilities?: unknown })?.vulnerabilities;
  if (!Array.isArray(list)) return [];
  const out: { cve: string; added: string }[] = [];
  for (const v of list as { cveID?: unknown; dateAdded?: unknown }[]) {
    if (typeof v?.cveID === 'string' && /^CVE-\d{4}-\d{4,7}$/.test(v.cveID)) out.push({ cve: v.cveID, added: String(v.dateAdded ?? '').slice(0, 10) });
  }
  return out;
}

// ---------------------------------------------------------------- relevance

const SEV_POINTS: Record<Severity, number> = { CRITICAL: 40, HIGH: 30, MODERATE: 20, UNKNOWN: 15, LOW: 10 };
const TIER_POINTS: Record<number, number> = { 1: 15, 2: 5, 3: 0 };

/**
 * 0–100: how much this advisory should matter for this engagement. The version already matched (OSV only
 * returns advisories that affect it); on top: severity, actively exploited (KEV), public PoC, asset value.
 */
export function relevance(a: { severity: Severity; kev: boolean; poc: boolean }, tier: number): number {
  return SEV_POINTS[a.severity] + (a.kev ? 30 : 0) + (a.poc ? 15 : 0) + (TIER_POINTS[tier] ?? 0);
}

// ---------------------------------------------------------------- store

export async function audit(db: D1Database, at: number, actorId: number, engagement: string | null, action: string, target: string | null = null) {
  await db.prepare('INSERT INTO saw_audit (at, actor_id, engagement, action, target) VALUES (?, ?, ?, ?, ?)')
    .bind(at, actorId, engagement, action, target?.slice(0, 200) ?? null).run();
}

export async function getEngagement(db: D1Database, slug: string) {
  return db.prepare('SELECT * FROM saw_engagements WHERE slug = ?').bind(slug).first<{
    slug: string; name: string; alert_chat: number | null; active: number; created_by: number;
  }>();
}

export async function requireEngagement(db: D1Database, slug: string) {
  const e = await getEngagement(db, slug);
  if (!e) throw new UserError('No such engagement. See /engagements.');
  return e;
}

export async function scopeOf(db: D1Database, slug: string) {
  const { results } = await db.prepare('SELECT kind, value FROM saw_scope WHERE engagement = ? ORDER BY value').bind(slug).all<{ kind: string; value: string }>();
  return results;
}

export async function stackOf(db: D1Database, slug: string): Promise<Component[]> {
  const { results } = await db.prepare('SELECT * FROM saw_stack WHERE engagement = ? ORDER BY id LIMIT ?').bind(slug, MAX_STACK).all<Component>();
  return results;
}

export async function addComponent(db: D1Database, now: number, actorId: number, slug: string, c: ReturnType<typeof parseStackArgs>): Promise<number> {
  const scope = await scopeOf(db, slug);
  if (!inScope(c.asset, scope)) {
    await audit(db, now, actorId, slug, 'stack_refused_out_of_scope', c.asset);
    throw new UserError(`${c.asset} is not in this engagement's scope. Add it with /scope first.`);
  }
  const count = await db.prepare('SELECT COUNT(*) AS n FROM saw_stack WHERE engagement = ?').bind(slug).first<{ n: number }>();
  if ((count?.n ?? 0) >= MAX_STACK) throw new UserError(`An engagement holds at most ${MAX_STACK} components.`);
  const row = await db.prepare(
    'INSERT INTO saw_stack (engagement, asset, ecosystem, package, version, tier, added_by, added_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ' +
    'ON CONFLICT DO UPDATE SET tier = excluded.tier RETURNING id',
  ).bind(slug, c.asset, c.ecosystem, c.pkg, c.version, c.tier, actorId, now).first<{ id: number }>();
  await audit(db, now, actorId, slug, 'stack_add', `${c.asset} ${c.ecosystem}/${c.pkg}@${c.version}`);
  return row!.id;
}

/** The components a scan may look at: still in scope right now (scope can shrink after a component was added). */
export async function scannable(db: D1Database, slug: string): Promise<Component[]> {
  const scope = await scopeOf(db, slug);
  if (!scope.length) return [];
  return (await stackOf(db, slug)).filter((c) => inScope(c.asset, scope));
}

export async function knownPairs(db: D1Database, slug: string): Promise<Set<string>> {
  const { results } = await db.prepare('SELECT component_id, vuln_id FROM saw_findings WHERE engagement = ?').bind(slug).all<{ component_id: number; vuln_id: string }>();
  return new Set(results.map((r) => `${r.component_id}|${r.vuln_id}`));
}

export async function isKev(db: D1Database, ids: string[]): Promise<boolean> {
  const cves = ids.filter((x) => /^CVE-\d{4}-\d{4,7}$/.test(x)).slice(0, 10);
  if (!cves.length) return false;
  const row = await db.prepare(`SELECT 1 AS hit FROM saw_kev WHERE cve_id IN (${cves.map(() => '?').join(',')}) LIMIT 1`).bind(...cves).first();
  return row !== null;
}

/** Stores a finding once. Returns it only if it is new, so each advisory is alerted once per component. */
export async function storeFinding(db: D1Database, now: number, slug: string, comp: Component, adv: Advisory, kev: boolean): Promise<Finding | null> {
  const score = relevance({ severity: adv.severity, kev, poc: adv.poc }, comp.tier);
  return db.prepare(
    'INSERT INTO saw_findings (engagement, component_id, vuln_id, aliases, summary, severity, kev, poc, score, first_seen, updated_at) ' +
    'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING RETURNING rowid, *',
  ).bind(slug, comp.id, adv.id, adv.aliases.join(' '), adv.summary, adv.severity, kev ? 1 : 0, adv.poc ? 1 : 0, score, now, now).first<Finding>();
}

export async function topFindings(db: D1Database, slug: string, limit = 10): Promise<(Finding & Component)[]> {
  const { results } = await db.prepare(
    'SELECT f.rowid AS rowid, f.*, s.asset, s.ecosystem, s.package, s.version, s.tier FROM saw_findings f ' +
    "JOIN saw_stack s ON s.id = f.component_id WHERE f.engagement = ? AND f.status IN ('new', 'ack') " +
    'ORDER BY f.score DESC, f.first_seen DESC LIMIT ?',
  ).bind(slug, limit).all<Finding & Component>();
  return results;
}

export async function setFindingStatus(db: D1Database, now: number, actorId: number, rowid: number, status: 'ack' | 'ignored' | 'fixed') {
  const row = await db.prepare('UPDATE saw_findings SET status = ?, updated_at = ? WHERE rowid = ? RETURNING engagement, vuln_id')
    .bind(status, now, rowid).first<{ engagement: string; vuln_id: string }>();
  if (!row) throw new UserError('That finding no longer exists.');
  await audit(db, now, actorId, row.engagement, `finding_${status}`, row.vuln_id);
  return row;
}

/** Replaces the KEV list in chunks (D1 batch). */
export async function storeKev(db: D1Database, items: { cve: string; added: string }[]): Promise<number> {
  for (let i = 0; i < items.length; i += 100) {
    await db.batch(items.slice(i, i + 100).map((k) =>
      db.prepare('INSERT INTO saw_kev (cve_id, added) VALUES (?, ?) ON CONFLICT DO NOTHING').bind(k.cve, k.added)));
  }
  return items.length;
}

/** /forget: the engagements this user created, with their scope, stack and findings; their audit rows lose the id. */
export async function forgetUser(db: D1Database, userId: number): Promise<void> {
  const { results } = await db.prepare('SELECT slug FROM saw_engagements WHERE created_by = ?').bind(userId).all<{ slug: string }>();
  for (const { slug } of results) await deleteEngagement(db, slug);
  await db.prepare('UPDATE saw_audit SET actor_id = 0 WHERE actor_id = ?').bind(userId).run();
}

export async function deleteEngagement(db: D1Database, slug: string): Promise<void> {
  await db.batch([
    db.prepare('DELETE FROM saw_findings WHERE engagement = ?').bind(slug),
    db.prepare('DELETE FROM saw_stack WHERE engagement = ?').bind(slug),
    db.prepare('DELETE FROM saw_scope WHERE engagement = ?').bind(slug),
    db.prepare('DELETE FROM saw_engagements WHERE slug = ?').bind(slug),
  ]);
}

/** Nightly: findings nobody touched in 90 days and audit rows past 90 days (MYO062 rule 4). */
export async function retention(db: D1Database, now: number): Promise<Record<string, number>> {
  const [f, a] = await db.batch([
    db.prepare('DELETE FROM saw_findings WHERE updated_at < ?').bind(now - KEEP_SEC),
    db.prepare('DELETE FROM saw_audit WHERE at < ?').bind(now - KEEP_SEC),
  ]);
  return { findings: f?.meta.changes ?? 0, audit: a?.meta.changes ?? 0 };
}

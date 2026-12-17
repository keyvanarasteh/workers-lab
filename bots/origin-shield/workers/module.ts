import {
  defineEndpoint, defineModule, escapeHtml, guarded, HttpError, isGlobalAdmin, list, log, nowSec,
  ownerOnly, TelegramError, UserError,
  type BotContext, type EndpointContext, type Env, type TaskContext,
} from '@workers-lab/engine';
import {
  analyzeCloaking, buildCidrBundle, buildPostureMarkdown, collectPassivePosture,
  DEFAULT_CF_IPV4, DEFAULT_CF_IPV6, fetchCloudflareCidrs, generateOriginFirewall,
  lintFirewallConfig, normalizeDomain,
  type CidrBundle, type CloakingFinding, type CloakingReport, type FirewallFormat,
} from './analyzer';
import { en, tr } from './locales';

const CIDR_CACHE_KEY = 'os:cf:cidrs';
const REPORT_CACHE_PREFIX = 'os:report:';
const CIDR_TTL_SEC = 12 * 3600;
const REPORT_TTL_SEC = 6 * 3600;
const RETENTION_SEC = 30 * 86_400;
const MAX_CRON_DOMAINS = 4;

interface DomainRow {
  domain: string;
  added_by: number;
  last_score: number | null;
  last_grade: string | null;
  muted_until: number;
  created_at: number;
  updated_at: number;
}

interface AuditRow {
  id: number;
  domain: string;
  actor_id: number;
  score: number;
  grade: string;
  cloaked: number;
  findings_json: string;
  created_at: number;
}

interface CidrSnapshotRow {
  id: number;
  sha256: string;
  ipv4_count: number;
  ipv6_count: number;
  cidrs_json: string;
  created_at: number;
}

/** Quota-safe KV put: catches refused daily-quota writes so bot stays operational. */
async function tryKvPut(cache: KVNamespace, key: string, value: string, ttl: number): Promise<boolean> {
  try {
    await cache.put(key, value, { expirationTtl: ttl });
    return true;
  } catch (err) {
    log('warn', 'origin-shield kv put failed', { key, error: String(err) });
    return false;
  }
}

async function recordAuditLog(
  db: D1Database,
  actorId: number,
  action: string,
  target: string,
  decision: 'ALLOW' | 'DENY',
  detail: string,
): Promise<void> {
  await db
    .prepare('INSERT INTO os_audit_log (actor_id, action, target, decision, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .bind(actorId, action, target.slice(0, 120), decision, detail.slice(0, 240), nowSec())
    .run();
}

async function getActiveCidrs(c: { env: Env }): Promise<CidrBundle> {
  const cached = await c.env.CACHE.get(CIDR_CACHE_KEY);
  if (cached) {
    try {
      const parsed = JSON.parse(cached) as CidrBundle;
      if (Array.isArray(parsed.ipv4) && Array.isArray(parsed.ipv6) && parsed.sha256) return parsed;
    } catch {
      // ignore corrupted cache
    }
  }
  const latest = await c.env.DB.prepare(
    'SELECT id, sha256, ipv4_count, ipv6_count, cidrs_json, created_at FROM os_cidr_snapshots ORDER BY id DESC LIMIT 1',
  ).first<CidrSnapshotRow>();
  if (latest) {
    try {
      const parsed = JSON.parse(latest.cidrs_json) as { ipv4: string[]; ipv6: string[] };
      return { ipv4: parsed.ipv4, ipv6: parsed.ipv6, sha256: latest.sha256, fetchedAt: latest.created_at };
    } catch {
      // fall through to default baseline
    }
  }
  return buildCidrBundle(DEFAULT_CF_IPV4, DEFAULT_CF_IPV6, nowSec());
}

/** Fail-closed allow-list check: returns the domain row or throws UserError after logging denial. */
async function requireAllowListed(db: D1Database, actorId: number, action: string, rawDomain: string): Promise<DomainRow> {
  const domain = normalizeDomain(rawDomain);
  const row = await db
    .prepare('SELECT domain, added_by, last_score, last_grade, muted_until, created_at, updated_at FROM os_domains WHERE domain = ?')
    .bind(domain)
    .first<DomainRow>();
  if (!row) {
    await recordAuditLog(db, actorId, action, domain, 'DENY', 'Domain not in allow-list (fail-closed)');
    throw new UserError(`Refused (fail-closed): ${domain} is not in the authorized allow-list.`);
  }
  return row;
}

export async function runDomainAudit(c: { env: Env }, actorId: number, rawDomain: string): Promise<CloakingReport> {
  const row = await requireAllowListed(c.env.DB, actorId, 'audit', rawDomain);
  const cidrs = await getActiveCidrs(c);
  const { dns, edge } = await collectPassivePosture(row.domain);
  const report = analyzeCloaking(row.domain, dns, edge, [...cidrs.ipv4, ...cidrs.ipv6]);
  const now = nowSec();

  await c.env.DB.batch([
    c.env.DB.prepare(
      'INSERT INTO os_audits (domain, actor_id, score, grade, cloaked, findings_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    ).bind(row.domain, actorId, report.score, report.grade, report.cloaked ? 1 : 0, JSON.stringify(report.findings), now),
    c.env.DB.prepare(
      'UPDATE os_domains SET last_score = ?, last_grade = ?, updated_at = ? WHERE domain = ?',
    ).bind(report.score, report.grade, now, row.domain),
    c.env.DB.prepare(
      'INSERT INTO os_audit_log (actor_id, action, target, decision, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    ).bind(actorId, 'audit', row.domain, 'ALLOW', `score=${report.score} grade=${report.grade} findings=${report.findings.length}`, now),
  ]);

  return report;
}

function formatAuditHtml(report: CloakingReport): string {
  const badge = report.cloaked ? '🛡️ CLOAKED' : '⚠️ BYPASS RISK';
  const lines = [
    `<b>Origin Shield Audit — ${escapeHtml(report.domain)}</b>`,
    `Status: <b>${badge}</b> · Score: <b>${report.score}/100 (${report.grade})</b>`,
    `DNS A: <code>${escapeHtml(report.dns.a.join(', ') || 'none')}</code>`,
    `CF-Ray: <code>${escapeHtml(report.edge.cfRay ?? 'missing')}</code>`,
    '',
  ];
  if (report.findings.length === 0) {
    lines.push('✅ No origin exposure or cloaking issues detected.');
  } else {
    for (const f of report.findings.slice(0, 6)) {
      lines.push(`• <b>[${f.severity}] ${escapeHtml(f.code)}</b> — ${escapeHtml(f.title)}`);
      lines.push(`  <i>${escapeHtml(f.detail)}</i>`);
    }
  }
  return lines.join('\n');
}

function formatLintHtml(raw: string): string {
  const report = lintFirewallConfig(raw);
  const lines = [
    `<b>Origin Firewall Bypass Linter</b>`,
    `Risk: <b>${report.risk}</b> · Lines checked: ${report.linesChecked} · Findings: ${report.findings.length}`,
    '',
  ];
  if (report.findings.length === 0) {
    lines.push('✅ No WAF-bypass or real-IP spoofing flaws detected.');
  } else {
    for (const f of report.findings.slice(0, 8)) {
      lines.push(`• <b>[${f.severity}] ${escapeHtml(f.code)}</b> (L${f.line}) — ${escapeHtml(f.title)}`);
      lines.push(`  <i>Fix:</i> ${escapeHtml(f.fix)}`);
    }
  }
  return lines.join('\n');
}

/** Cron (every 6h): check Cloudflare CIDR drift + passive cloaking regression on enrolled allow-listed domains. */
export async function driftSweep(c: BotContext): Promise<void> {
  const now = nowSec();
  const bundle = await fetchCloudflareCidrs(now);
  await tryKvPut(c.env.CACHE, CIDR_CACHE_KEY, JSON.stringify(bundle), CIDR_TTL_SEC);

  const prev = await c.env.DB.prepare(
    'SELECT id, sha256, ipv4_count, ipv6_count, cidrs_json, created_at FROM os_cidr_snapshots ORDER BY id DESC LIMIT 1',
  ).first<CidrSnapshotRow>();

  if (!prev || prev.sha256 !== bundle.sha256) {
    await c.env.DB.prepare(
      'INSERT INTO os_cidr_snapshots (sha256, ipv4_count, ipv6_count, cidrs_json, created_at) VALUES (?, ?, ?, ?, ?)',
    )
      .bind(bundle.sha256, bundle.ipv4.length, bundle.ipv6.length, JSON.stringify({ ipv4: bundle.ipv4, ipv6: bundle.ipv6 }), now)
      .run();
    if (prev) {
      await c.enqueue('alert', {
        kind: 'cidr_drift',
        previousSha: prev.sha256.slice(0, 12),
        currentSha: bundle.sha256.slice(0, 12),
        ipv4Count: bundle.ipv4.length,
        ipv6Count: bundle.ipv6.length,
      });
    }
  }

  const { results } = await c.env.DB.prepare(
    'SELECT domain, added_by, last_score, last_grade, muted_until, created_at, updated_at FROM os_domains WHERE muted_until <= ? ORDER BY updated_at ASC LIMIT ?',
  )
    .bind(now, MAX_CRON_DOMAINS)
    .all<DomainRow>();

  for (const row of results) {
    try {
      const { dns, edge } = await collectPassivePosture(row.domain);
      const report = analyzeCloaking(row.domain, dns, edge, [...bundle.ipv4, ...bundle.ipv6]);
      await c.env.DB.batch([
        c.env.DB.prepare(
          'INSERT INTO os_audits (domain, actor_id, score, grade, cloaked, findings_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
        ).bind(row.domain, row.added_by, report.score, report.grade, report.cloaked ? 1 : 0, JSON.stringify(report.findings), now),
        c.env.DB.prepare('UPDATE os_domains SET last_score = ?, last_grade = ?, updated_at = ? WHERE domain = ?').bind(
          report.score,
          report.grade,
          now,
          row.domain,
        ),
      ]);
      const dropped = row.last_score !== null && report.score < row.last_score;
      if (dropped || !report.cloaked) {
        await c.enqueue('alert', {
          kind: 'cloaking_regression',
          domain: row.domain,
          previousScore: row.last_score,
          score: report.score,
          grade: report.grade,
          topFinding: report.findings[0]?.title ?? 'Origin exposure detected',
        });
      }
    } catch (err) {
      log('warn', 'origin-shield cron domain check failed', { domain: row.domain, error: String(err) });
    }
  }
}

export interface AlertPayload {
  kind: 'cidr_drift' | 'cloaking_regression';
  domain?: string;
  previousScore?: number | null;
  score?: number;
  grade?: string;
  topFinding?: string;
  previousSha?: string;
  currentSha?: string;
  ipv4Count?: number;
  ipv6Count?: number;
  cursor?: number;
}

/** Queue task (max_retries: 0): at-most-once HTML alert fan-out to ADMIN_CHAT_IDS. */
export async function sendAlert(input: unknown, c: TaskContext): Promise<void> {
  const payload = (input ?? {}) as AlertPayload;
  const admins = list(c.env.ADMIN_CHAT_IDS)
    .map((s) => Number(s))
    .filter((n) => Number.isSafeInteger(n) && n !== 0);
  if (!admins.length) return;

  const start = payload.cursor ?? 0;
  let text = '';
  let kb: Array<Array<{ text: string; data: string }>> | undefined;

  if (payload.kind === 'cidr_drift') {
    text =
      `<b>⚠️ Cloudflare Edge CIDR Drift Detected</b>\n` +
      `Previous: <code>${escapeHtml(payload.previousSha ?? 'n/a')}</code>\n` +
      `Current: <code>${escapeHtml(payload.currentSha ?? 'n/a')}</code>\n` +
      `Ranges: ${payload.ipv4Count ?? 0} IPv4 · ${payload.ipv6Count ?? 0} IPv6\n` +
      `Regenerate origin firewall rules with <code>/genfw</code>.`;
  } else if (payload.kind === 'cloaking_regression' && payload.domain) {
    text =
      `<b>🚨 Origin Cloaking Regression — ${escapeHtml(payload.domain)}</b>\n` +
      `Score: <b>${payload.score ?? 0}/100 (${escapeHtml(payload.grade ?? 'F')})</b>` +
      (payload.previousScore != null ? ` (was ${payload.previousScore})` : '') +
      `\nTop finding: ${escapeHtml(payload.topFinding ?? 'Exposure detected')}`;
    const d = payload.domain.slice(0, 48);
    kb = [
      [
        { text: 'UFW Rules', data: `os:gen:ufw:${d}` },
        { text: 'Nginx mTLS', data: `os:gen:nginx:${d}` },
      ],
      [
        { text: 'Acknowledge', data: `os:ack:${d}` },
        { text: 'Mute 24h', data: `os:mute:${d}` },
      ],
    ];
  } else {
    return;
  }

  for (let i = start; i < admins.length; i++) {
    const chatId = admins[i]!;
    try {
      await c.api.sendMessage({
        chat_id: chatId,
        text,
        parse_mode: 'HTML',
        ...(kb ? { reply_markup: { inline_keyboard: kb.map((row) => row.map((b) => ({ text: b.text, callback_data: b.data }))) } } : {}),
      });
    } catch (err) {
      if (err instanceof TelegramError && err.retryAfter) {
        await c.enqueue('alert', { ...payload, cursor: i }, { delay: err.retryAfter });
        return;
      }
      log('warn', 'origin-shield alert send failed', { chatId, error: String(err) });
    }
  }
}

function assertEndpointOwner(c: EndpointContext): void {
  const admins = list(c.env.ADMIN_CHAT_IDS);
  if (!admins.includes(String(c.user.id))) {
    throw new HttpError(403, 'Admins only.');
  }
}

const epDashboard = defineEndpoint('dashboard', async (_input: Record<string, unknown>, c: EndpointContext) => {
  assertEndpointOwner(c);
  const [domains, audits, cidr, logs] = await Promise.all([
    c.env.DB.prepare('SELECT domain, last_score, last_grade, muted_until, updated_at FROM os_domains ORDER BY domain ASC LIMIT 30').all<DomainRow>(),
    c.env.DB.prepare('SELECT id, domain, score, grade, cloaked, findings_json, created_at FROM os_audits ORDER BY id DESC LIMIT 15').all<AuditRow>(),
    getActiveCidrs(c),
    c.env.DB.prepare('SELECT actor_id, action, target, decision, detail, created_at FROM os_audit_log ORDER BY id DESC LIMIT 15').all(),
  ]);
  return {
    domains: domains.results,
    audits: audits.results.map((a) => ({ ...a, findings: JSON.parse(a.findings_json) as CloakingFinding[] })),
    cidr: { sha256: cidr.sha256, ipv4Count: cidr.ipv4.length, ipv6Count: cidr.ipv6.length, fetchedAt: cidr.fetchedAt },
    logs: logs.results,
  };
});

const epAllow = defineEndpoint('allow', async (input: Record<string, unknown>, c: EndpointContext) => {
  assertEndpointOwner(c);
  const action = String(input.action ?? '');
  const domain = normalizeDomain(String(input.domain ?? ''));
  const now = nowSec();
  if (action === 'add') {
    await c.env.DB.prepare(
      'INSERT INTO os_domains (domain, added_by, created_at, updated_at) VALUES (?, ?, ?, ?) ' +
      'ON CONFLICT(domain) DO UPDATE SET updated_at = excluded.updated_at',
    ).bind(domain, c.user.id, now, now).run();
    await recordAuditLog(c.env.DB, c.user.id, 'allow_add', domain, 'ALLOW', 'Added via Mini App');
    return { ok: true, domain };
  }
  if (action === 'remove') {
    await c.env.DB.prepare('DELETE FROM os_domains WHERE domain = ?').bind(domain).run();
    await recordAuditLog(c.env.DB, c.user.id, 'allow_remove', domain, 'ALLOW', 'Removed via Mini App');
    return { ok: true, domain };
  }
  throw new HttpError(400, 'Action must be "add" or "remove".');
});

const epAudit = defineEndpoint('audit', async (input: Record<string, unknown>, c: EndpointContext) => {
  assertEndpointOwner(c);
  try {
    return await runDomainAudit(c, c.user.id, String(input.domain ?? ''));
  } catch (err) {
    if (err instanceof UserError) throw new HttpError(400, err.message);
    throw err;
  }
});

const epGenFw = defineEndpoint('genfw', async (input: Record<string, unknown>, c: EndpointContext) => {
  assertEndpointOwner(c);
  const format = String(input.format ?? 'ufw').toLowerCase() as FirewallFormat;
  if (!['ufw', 'nftables', 'nginx'].includes(format)) throw new HttpError(400, 'Format must be ufw, nftables, or nginx.');
  try {
    const row = await requireAllowListed(c.env.DB, c.user.id, 'genfw', String(input.domain ?? ''));
    const cidrs = await getActiveCidrs(c);
    const config = generateOriginFirewall(format, row.domain, cidrs);
    await recordAuditLog(c.env.DB, c.user.id, 'genfw', row.domain, 'ALLOW', `format=${format}`);
    return { domain: row.domain, format, config, cidrSha256: cidrs.sha256 };
  } catch (err) {
    if (err instanceof UserError) throw new HttpError(400, err.message);
    throw err;
  }
});

const epLintFw = defineEndpoint('lintfw', async (input: Record<string, unknown>, _c: EndpointContext) => {
  try {
    return lintFirewallConfig(String(input.rules ?? ''));
  } catch (err) {
    if (err instanceof UserError) throw new HttpError(400, err.message);
    throw err;
  }
});

const epReport = defineEndpoint('report', async (input: Record<string, unknown>, c: EndpointContext) => {
  assertEndpointOwner(c);
  try {
    const row = await requireAllowListed(c.env.DB, c.user.id, 'report', String(input.domain ?? ''));
    const cacheKey = `${REPORT_CACHE_PREFIX}${row.domain}`;
    const cached = await c.env.CACHE.get(cacheKey);
    if (cached) return { domain: row.domain, markdown: cached, cached: true };

    const latest = await c.env.DB.prepare(
      'SELECT id, domain, score, grade, cloaked, findings_json, created_at FROM os_audits WHERE domain = ? ORDER BY id DESC LIMIT 1',
    ).bind(row.domain).first<AuditRow>();
    if (!latest) throw new HttpError(404, 'No audit found for this domain yet.');

    const cidrs = await getActiveCidrs(c);
    const md = buildPostureMarkdown(
      {
        domain: latest.domain,
        score: latest.score,
        grade: latest.grade as CloakingReport['grade'],
        cloaked: latest.cloaked === 1,
        dns: { a: [], aaaa: [], cname: [], mx: [], txt: [], caa: [] },
        edge: { status: 0, cfRay: latest.cloaked === 1 ? 'observed' : null, server: null, hsts: null, xcto: null, altSvc: null },
        findings: JSON.parse(latest.findings_json) as CloakingFinding[],
      },
      cidrs.sha256,
    );
    await tryKvPut(c.env.CACHE, cacheKey, md, REPORT_TTL_SEC);
    return { domain: row.domain, markdown: md, cached: false };
  } catch (err) {
    if (err instanceof UserError) throw new HttpError(400, err.message);
    throw err;
  }
});

export default defineModule({
  name: 'origin-shield',
  commands: [
    { command: 'allow', description: { tr: 'İzinli alan adlarını yönet (admin)', en: 'Manage authorized domain allow-list (admin)' }, admin: true },
    { command: 'audit', description: { tr: 'Pasif origin cloaking & WAF bypass denetimi (admin)', en: 'Run passive origin cloaking & bypass audit (admin)' }, admin: true },
    { command: 'genfw', description: { tr: 'Cloudflare-only + mTLS origin kuralı üret (admin)', en: 'Generate Cloudflare-only + mTLS origin firewall rules (admin)' }, admin: true },
    { command: 'lintfw', description: { tr: 'UFW/nftables/Nginx kurallarında bypass denetle', en: 'Lint UFW/nftables/Nginx rules for WAF bypass flaws' } },
    { command: 'cidrs', description: { tr: 'Cloudflare edge CIDR baseline özetini göster', en: 'Show active Cloudflare edge CIDR baseline' } },
    { command: 'report', description: { tr: 'Sanitize edilmiş Markdown duruş raporu üret (admin)', en: 'Generate sanitized Markdown posture report (admin)' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('allow', guarded(ownerOnly(), async (c, cmd) => {
      const [sub = '', rawDomain = ''] = cmd.args.trim().split(/\s+/);
      const actorId = c.userId ?? 0;
      const now = nowSec();
      if (sub === 'list' || !sub) {
        const { results } = await c.env.DB.prepare(
          'SELECT domain, last_score, last_grade, muted_until FROM os_domains ORDER BY domain ASC LIMIT 30',
        ).all<DomainRow>();
        if (!results.length) return c.reply(c.t('allow_empty'));
        const rows = results.map(
          (d) =>
            `• <code>${escapeHtml(d.domain)}</code>` +
            (d.last_score != null ? ` — ${d.last_score}/100 (${escapeHtml(d.last_grade ?? '-')})` : ' — pending'),
        );
        return c.reply(`${c.t('allow_title')}\n\n${rows.join('\n')}`);
      }
      if (sub === 'add') {
        const domain = normalizeDomain(rawDomain);
        await c.env.DB.prepare(
          'INSERT INTO os_domains (domain, added_by, created_at, updated_at) VALUES (?, ?, ?, ?) ' +
          'ON CONFLICT(domain) DO UPDATE SET updated_at = excluded.updated_at',
        ).bind(domain, actorId, now, now).run();
        await recordAuditLog(c.env.DB, actorId, 'allow_add', domain, 'ALLOW', 'Added via command');
        return c.reply(c.t('allow_added', { domain: escapeHtml(domain) }));
      }
      if (sub === 'remove') {
        const domain = normalizeDomain(rawDomain);
        await c.env.DB.prepare('DELETE FROM os_domains WHERE domain = ?').bind(domain).run();
        await recordAuditLog(c.env.DB, actorId, 'allow_remove', domain, 'ALLOW', 'Removed via command');
        return c.reply(c.t('allow_removed', { domain: escapeHtml(domain) }));
      }
      return c.reply(c.t('allow_usage'));
    }));

    r.onCommand('audit', guarded(ownerOnly(), async (c, cmd) => {
      const target = cmd.args.trim().split(/\s+/)[0] ?? '';
      if (!target) return c.reply(c.t('audit_usage'));
      const report = await runDomainAudit(c, c.userId ?? 0, target);
      const d = report.domain.slice(0, 48);
      return c.replyWithKeyboard(formatAuditHtml(report), [
        [
          { text: 'UFW Rules', data: `os:gen:ufw:${d}` },
          { text: 'Nginx mTLS', data: `os:gen:nginx:${d}` },
        ],
        [
          { text: 'Acknowledge', data: `os:ack:${d}` },
          { text: 'Mute 24h', data: `os:mute:${d}` },
        ],
      ]);
    }));

    r.onCommand('genfw', guarded(ownerOnly(), async (c, cmd) => {
      const [fmtRaw = '', target = ''] = cmd.args.trim().split(/\s+/);
      const fmt = fmtRaw.toLowerCase() as FirewallFormat;
      if (!['ufw', 'nftables', 'nginx'].includes(fmt) || !target) return c.reply(c.t('genfw_usage'));
      const row = await requireAllowListed(c.env.DB, c.userId ?? 0, 'genfw', target);
      const cidrs = await getActiveCidrs(c);
      const config = generateOriginFirewall(fmt, row.domain, cidrs);
      await recordAuditLog(c.env.DB, c.userId ?? 0, 'genfw', row.domain, 'ALLOW', `format=${fmt}`);
      return c.reply(
        `<b>Origin Firewall (${escapeHtml(fmt.toUpperCase())}) — ${escapeHtml(row.domain)}</b>\n` +
        `<pre>${escapeHtml(config.slice(0, 3400))}</pre>`,
      );
    }));

    r.onCommand('lintfw', async (c, cmd) => {
      if (!cmd.args.trim()) return c.reply(c.t('lintfw_usage'));
      return c.reply(formatLintHtml(cmd.args));
    });

    r.onCommand('cidrs', async (c) => {
      const cidrs = await getActiveCidrs(c);
      return c.reply(
        `<b>Cloudflare Edge CIDR Baseline</b>\n` +
        `SHA-256: <code>${escapeHtml(cidrs.sha256.slice(0, 16))}</code>\n` +
        `IPv4 ranges: <b>${cidrs.ipv4.length}</b> · IPv6 ranges: <b>${cidrs.ipv6.length}</b>\n` +
        `Sample IPv4: <code>${escapeHtml(cidrs.ipv4.slice(0, 4).join(', '))}</code>`,
      );
    });

    r.onCommand('report', guarded(ownerOnly(), async (c, cmd) => {
      const target = cmd.args.trim().split(/\s+/)[0] ?? '';
      if (!target) return c.reply(c.t('report_usage'));
      const row = await requireAllowListed(c.env.DB, c.userId ?? 0, 'report', target);
      const latest = await c.env.DB.prepare(
        'SELECT id, domain, score, grade, cloaked, findings_json, created_at FROM os_audits WHERE domain = ? ORDER BY id DESC LIMIT 1',
      ).bind(row.domain).first<AuditRow>();
      if (!latest) return c.reply(c.t('no_audit_yet', { domain: escapeHtml(row.domain) }));
      const cidrs = await getActiveCidrs(c);
      const md = buildPostureMarkdown(
        {
          domain: latest.domain,
          score: latest.score,
          grade: latest.grade as CloakingReport['grade'],
          cloaked: latest.cloaked === 1,
          dns: { a: [], aaaa: [], cname: [], mx: [], txt: [], caa: [] },
          edge: { status: 0, cfRay: latest.cloaked === 1 ? 'observed' : null, server: null, hsts: null, xcto: null, altSvc: null },
          findings: JSON.parse(latest.findings_json) as CloakingFinding[],
        },
        cidrs.sha256,
      );
      await tryKvPut(c.env.CACHE, `${REPORT_CACHE_PREFIX}${row.domain}`, md, REPORT_TTL_SEC);
      return c.reply(`<pre>${escapeHtml(md.slice(0, 3500))}</pre>`);
    }));

    r.onCallbackPrefix('os:', async (c, { rest }) => {
      if (!isGlobalAdmin(c)) return c.answer('Admins only.', { show_alert: true });
      const parts = rest.split(':');
      const kind = parts[0];
      if (kind === 'gen' && parts.length >= 3) {
        const fmt = parts[1] as FirewallFormat;
        const domain = normalizeDomain(parts.slice(2).join(':'));
        const row = await requireAllowListed(c.env.DB, c.userId ?? 0, 'cb_genfw', domain);
        const cidrs = await getActiveCidrs(c);
        const config = generateOriginFirewall(fmt, row.domain, cidrs);
        await c.answer('Generated');
        return c.reply(`<b>${escapeHtml(fmt.toUpperCase())} — ${escapeHtml(row.domain)}</b>\n<pre>${escapeHtml(config.slice(0, 3400))}</pre>`);
      }
      if (kind === 'mute' && parts.length >= 2) {
        const domain = normalizeDomain(parts.slice(1).join(':'));
        await c.env.DB.prepare('UPDATE os_domains SET muted_until = ? WHERE domain = ?').bind(nowSec() + 86_400, domain).run();
        await recordAuditLog(c.env.DB, c.userId ?? 0, 'mute', domain, 'ALLOW', 'Muted 24h');
        await c.answer('Muted 24h');
        return c.reply(c.t('muted_ok', { domain: escapeHtml(domain) }));
      }
      if (kind === 'ack' && parts.length >= 2) {
        const domain = normalizeDomain(parts.slice(1).join(':'));
        await recordAuditLog(c.env.DB, c.userId ?? 0, 'ack', domain, 'ALLOW', 'Acknowledged findings');
        await c.answer('Acknowledged');
        return c.reply(c.t('ack_ok', { domain: escapeHtml(domain) }));
      }
      return c.answer('Unknown action.');
    });
  },
  schedules: {
    '0 */6 * * *': driftSweep,
  },
  tasks: {
    alert: sendAlert,
  },
  endpoints: {
    dashboard: epDashboard,
    allow: epAllow,
    audit: epAudit,
    genfw: epGenFw,
    lintfw: epLintFw,
    report: epReport,
  },
  privacy: {
    tr: 'origin-shield yalnızca yetkili alan adlarını, pasif DNS/edge denetim özetlerini, Cloudflare CIDR snapshot özetini ve denetim günlüğünü (30 gün) saklar; /forget tüm kullanıcı verilerini siler.',
    en: 'origin-shield stores only allow-listed domains, passive DNS/edge audit summaries, Cloudflare CIDR snapshots, and audit logs (30d retention); /forget deletes all user data.',
  },
  async forget(db, userId) {
    await db.batch([
      db.prepare('DELETE FROM os_domains WHERE added_by = ?').bind(userId),
      db.prepare('DELETE FROM os_audits WHERE actor_id = ?').bind(userId),
      db.prepare('DELETE FROM os_audit_log WHERE actor_id = ?').bind(userId),
    ]);
  },
  async cleanup(c) {
    const cutoff = nowSec() - RETENTION_SEC;
    const [a, l] = await c.env.DB.batch([
      c.env.DB.prepare('DELETE FROM os_audits WHERE created_at < ?').bind(cutoff),
      c.env.DB.prepare('DELETE FROM os_audit_log WHERE created_at < ?').bind(cutoff),
    ]);
    return { os_audits: a?.meta?.changes ?? 0, os_audit_log: l?.meta?.changes ?? 0 };
  },
});

import {
  HttpError,
  TelegramError,
  UserError,
  adminOnly,
  defineEndpoint,
  defineModule,
  envOf,
  escapeHtml,
  guarded,
  hex,
  hmacSha256,
  isChatAdmin,
  json,
  list,
  log,
  nowSec,
  paginate,
  paginationKeyboard,
  rateLimit,
  safeEqual,
  sha256Hex,
  type AppContext,
  type BotContext,
  type Btn,
  type EndpointContext,
  type TaskContext,
} from '@workers-lab/engine';
import { en, tr } from './locales';
import {
  assertTargetInScope,
  buildAttestation,
  parseCheckKind,
  parseSeverity,
  recordAudit,
  runPassiveProbe,
  validateScopeDomain,
  type FindingRow,
  type LedgerEnv,
} from './probe';

const FINDINGS_PAGE_SIZE = 5;
const ALERT_BATCH = 25;
const MAX_LAB_BYTES = 8 * 1024;

interface RegressionAlertPayload {
  text: string;
  cursor?: number;
}

function statusBadge(status: FindingRow['status']): string {
  if (status === 'fixed') return '🟢 fixed';
  if (status === 'regressed') return '🔴 regressed';
  return '🟡 open';
}

function findingButtons(id: number): Btn[][] {
  return [[
    { text: '🔄 Passive Retest', data: `rl:retest:${id}` },
    { text: '📜 Attest', data: `rl:attest:${id}` },
    { text: '🗑 Delete', data: `rl:del:${id}` },
  ]];
}

async function renderFindingsPage(c: AppContext, pageNum: number, edit = false): Promise<unknown> {
  const page = await paginate<FindingRow>(
    c.env.DB,
    'SELECT id, title, severity, check_kind, target_url, status, baseline_hash, last_hash, last_detail, created_by, created_at, checked_at FROM rl_findings ORDER BY id DESC',
    [],
    { page: pageNum, size: FINDINGS_PAGE_SIZE },
  );
  if (!page.rows.length && page.page === 0) {
    return edit ? c.edit(c.t('findings_empty')) : c.reply(c.t('findings_empty'));
  }
  const countRow = await c.env.DB.prepare('SELECT COUNT(*) AS n FROM rl_findings').first<{ n: number }>();
  const lines = page.rows.map(
    (f) =>
      `• <b>#${f.id}</b> [${escapeHtml(f.severity)}] ${statusBadge(f.status)} — <b>${escapeHtml(f.title)}</b>\n` +
      `  <code>${escapeHtml(f.check_kind)}</code> · <code>${escapeHtml(f.target_url)}</code>`,
  );
  const text = `${c.t('findings_title', { count: countRow?.n ?? page.rows.length })}\n\n${lines.join('\n')}`;
  const actionRows: Btn[][] = page.rows.map((f) => [
    { text: `🔄 #${f.id}`, data: `rl:retest:${f.id}` },
    { text: `📜 #${f.id}`, data: `rl:attest:${f.id}` },
  ]);
  const rows = [...actionRows, ...paginationKeyboard('rl:page:', page)];
  return edit ? c.edit(text, { rows }) : c.replyWithKeyboard(text, rows);
}

export async function watchRegressions(c: BotContext): Promise<number> {
  const now = nowSec();
  const { results: fixed } = await c.env.DB
    .prepare(
      'SELECT id, title, severity, check_kind, target_url, status, baseline_hash, last_hash, last_detail, created_by, created_at, checked_at ' +
        "FROM rl_findings WHERE status = 'fixed' ORDER BY checked_at ASC LIMIT 5",
    )
    .all<FindingRow>();

  let regressedCount = 0;
  for (const f of fixed) {
    try {
      const outcome = await runPassiveProbe(c.env.DB, f, 0, now);
      if (outcome.nextStatus === 'regressed') {
        regressedCount += 1;
        const text =
          `<b>🚨 Security Regression Detected (#${f.id})</b>\n` +
          `Finding: <b>${escapeHtml(f.title)}</b> (${escapeHtml(f.severity)})\n` +
          `Target: <code>${escapeHtml(f.target_url)}</code>\n` +
          `Detail: ${escapeHtml(outcome.detail)}\n` +
          `SHA-256: <code>${escapeHtml(outcome.evidenceHash.slice(0, 16))}…</code>`;
        await c.enqueue('regressionAlert', { text } satisfies RegressionAlertPayload);
      }
    } catch (err) {
      log('warn', 'retest-ledger watch skipped finding', { id: f.id, error: String(err) });
    }
  }
  return regressedCount;
}

export async function sendRegressionAlert(input: unknown, c: TaskContext): Promise<void> {
  const payload = (input ?? {}) as RegressionAlertPayload;
  if (!payload.text) return;

  const admins = list(c.env.ADMIN_CHAT_IDS)
    .map(Number)
    .filter((n) => Number.isSafeInteger(n) && n !== 0)
    .sort((a, b) => a - b);
  const cursor = payload.cursor ?? Number.MIN_SAFE_INTEGER;
  const batch = admins.filter((id) => id > cursor).slice(0, ALERT_BATCH);
  if (!batch.length) return;

  let last = cursor;
  for (const chatId of batch) {
    try {
      await c.api.sendMessage({
        chat_id: chatId,
        text: payload.text,
        parse_mode: 'HTML',
        link_preview_options: { is_disabled: true },
      });
    } catch (err) {
      if (err instanceof TelegramError && err.retryAfter) {
        await c.enqueue('regressionAlert', { ...payload, cursor: last }, { delay: err.retryAfter });
        return;
      }
      log('warn', 'retest-ledger alert failed', { chatId, error: String(err) });
    }
    last = chatId;
  }
  if (batch.length === ALERT_BATCH) {
    await c.enqueue('regressionAlert', { ...payload, cursor: last }, { delay: 1 });
  }
}

async function readLimitedText(req: Request, maxBytes: number): Promise<string> {
  const declared = Number(req.headers.get('content-length') ?? '0');
  if (Number.isFinite(declared) && declared > maxBytes) throw new HttpError(413, 'Body too large');
  const text = await req.text();
  if (text.length > maxBytes) throw new HttpError(413, 'Body too large');
  return text;
}

export default defineModule({
  name: 'retest-ledger',
  commands: [
    { command: 'roe', description: { tr: 'Angajman kurallarını (RoE) göster', en: 'Show Rules of Engagement (RoE)' } },
    { command: 'scope_add', description: { tr: 'Yetkili test kapsamına alan adı ekle', en: 'Add an authorized domain to scope' }, admin: true },
    { command: 'scope_list', description: { tr: 'Yetkili kapsam listesini göster', en: 'List authorized scope domains' }, admin: true },
    { command: 'scope_del', description: { tr: 'Alan adını kapsamdan çıkar', en: 'Remove a domain from scope' }, admin: true },
    { command: 'finding_add', description: { tr: 'Yeni pasif yeniden test bulgusu ekle', en: 'Record a finding for passive retesting' }, admin: true },
    { command: 'findings', description: { tr: 'Gizli bulguları listele', en: 'List confidential engagement findings' }, admin: true },
    { command: 'retest', description: { tr: 'Bir bulguyu pasif olarak yeniden doğrula', en: 'Run a passive retest on a finding' }, admin: true },
    { command: 'attest', description: { tr: 'İmzalı düzeltme kanıtı üret', en: 'Generate a signed remediation attestation' }, admin: true },
  ],
  locales: { tr, en },

  register(r) {
    r.onCommand('roe', (c) => c.reply(c.t('roe_text')));

    r.onCommand('scope_add', guarded(adminOnly(), async (c, cmd) => {
      const [rawDomain = '', ...noteParts] = cmd.args.trim().split(/\s+/);
      if (!rawDomain) throw new UserError(c.t('scope_usage'));
      const domain = validateScopeDomain(rawDomain);
      const note = noteParts.join(' ').slice(0, 120);
      const now = nowSec();
      const actorId = c.userId ?? 0;

      await c.env.DB
        .prepare(
          'INSERT INTO rl_scope (domain, note, added_by, created_at) VALUES (?, ?, ?, ?) ' +
            'ON CONFLICT(domain) DO UPDATE SET note = excluded.note, added_by = excluded.added_by, created_at = excluded.created_at',
        )
        .bind(domain, note, actorId, now)
        .run();
      await recordAudit(c.env.DB, actorId, 'scope_add', domain, note, now);
      return c.reply(c.t('scope_added', { domain: escapeHtml(domain) }));
    }));

    r.onCommand('scope_list', guarded(adminOnly(), async (c) => {
      const { results } = await c.env.DB
        .prepare('SELECT domain, note FROM rl_scope ORDER BY domain ASC')
        .all<{ domain: string; note: string }>();
      if (!results.length) return c.reply(c.t('scope_empty'));
      const lines = results.map((s) => `• <code>${escapeHtml(s.domain)}</code>${s.note ? ` — ${escapeHtml(s.note)}` : ''}`);
      return c.reply(`${c.t('scope_title')}\n\n${lines.join('\n')}`);
    }));

    r.onCommand('scope_del', guarded(adminOnly(), async (c, cmd) => {
      if (!cmd.args.trim()) throw new UserError(c.t('scope_del_usage'));
      const domain = validateScopeDomain(cmd.args);
      const res = await c.env.DB.prepare('DELETE FROM rl_scope WHERE domain = ?').bind(domain).run();
      const removed = (res.meta.changes ?? 0) > 0;
      if (removed) await recordAudit(c.env.DB, c.userId ?? 0, 'scope_del', domain);
      return c.reply(c.t(removed ? 'scope_removed' : 'scope_missing', { domain: escapeHtml(domain) }));
    }));

    r.onCommand('finding_add', guarded(adminOnly(), async (c, cmd) => {
      const [rawSev = '', rawKind = '', rawUrl = '', ...titleParts] = cmd.args.trim().split(/\s+/);
      const title = titleParts.join(' ').trim();
      if (!rawSev || !rawKind || !rawUrl || !title) throw new UserError(c.t('finding_usage'));

      const severity = parseSeverity(rawSev);
      const checkKind = parseCheckKind(rawKind);
      const actorId = c.userId ?? 0;
      const now = nowSec();
      const { url } = await assertTargetInScope(c.env.DB, rawUrl, actorId, now);
      const baselineHash = await sha256Hex(`${checkKind}|${url}|open|${now}`);

      const inserted = await c.env.DB
        .prepare(
          'INSERT INTO rl_findings (title, severity, check_kind, target_url, status, baseline_hash, created_by, created_at) ' +
            "VALUES (?, ?, ?, ?, 'open', ?, ?, ?) RETURNING id",
        )
        .bind(title.slice(0, 120), severity, checkKind, url, baselineHash, actorId, now)
        .first<{ id: number }>();

      const id = inserted?.id ?? 0;
      await recordAudit(c.env.DB, actorId, 'finding_add', url, `${severity}/${checkKind}`, now);

      return c.replyWithKeyboard(
        c.t('finding_added', {
          id,
          severity: escapeHtml(severity),
          check: escapeHtml(checkKind),
          url: escapeHtml(url),
          hash: escapeHtml(baselineHash.slice(0, 16) + '…'),
        }),
        findingButtons(id),
      );
    }));

    r.onCommand('findings', guarded(adminOnly(), (c) => renderFindingsPage(c, 0, false)));

    r.onCommand('retest', guarded(adminOnly(), async (c, cmd) => {
      const id = Number(cmd.args.trim());
      if (!Number.isInteger(id) || id <= 0) throw new UserError(c.t('retest_usage'));
      const finding = await c.env.DB
        .prepare('SELECT id, title, severity, check_kind, target_url, status, baseline_hash, last_hash, last_detail, created_by, created_at, checked_at FROM rl_findings WHERE id = ?')
        .bind(id)
        .first<FindingRow>();
      if (!finding) throw new UserError(c.t('finding_missing', { id }));

      const out = await runPassiveProbe(c.env.DB, finding, c.userId ?? 0);
      return c.replyWithKeyboard(
        `<b>🔄 Retest #${id} — ${statusBadge(out.nextStatus)}</b>\n` +
          `Finding: <b>${escapeHtml(finding.title)}</b>\n` +
          `Target: <code>${escapeHtml(finding.target_url)}</code>\n` +
          `Detail: ${escapeHtml(out.detail)}\n` +
          `Evidence SHA-256: <code>${escapeHtml(out.evidenceHash)}</code>`,
        findingButtons(id),
      );
    }));

    r.onCommand('attest', guarded(adminOnly(), async (c, cmd) => {
      const id = Number(cmd.args.trim());
      if (!Number.isInteger(id) || id <= 0) throw new UserError(c.t('attest_usage'));
      const finding = await c.env.DB
        .prepare('SELECT id, title, severity, check_kind, target_url, status, baseline_hash, last_hash, last_detail, created_by, created_at, checked_at FROM rl_findings WHERE id = ?')
        .bind(id)
        .first<FindingRow>();
      if (!finding) throw new UserError(c.t('finding_missing', { id }));

      const env = envOf<LedgerEnv>(c);
      const key = env.LAB_INGEST_SECRET || env.TELEGRAM_WEBHOOK_SECRET || '';
      const { markdown } = await buildAttestation(c.env.DB, c.env.CACHE, finding, c.userId ?? 0, key);
      return c.reply(`<pre>${escapeHtml(markdown)}</pre>`);
    }));

    r.onCallbackPrefix('rl:retest:', async (c, { rest }) => {
      if (!(await isChatAdmin(c))) return c.answer(c.t('admins_only'), { show_alert: true });
      const id = Number(rest);
      const finding = Number.isInteger(id) && id > 0
        ? await c.env.DB
            .prepare('SELECT id, title, severity, check_kind, target_url, status, baseline_hash, last_hash, last_detail, created_by, created_at, checked_at FROM rl_findings WHERE id = ?')
            .bind(id)
            .first<FindingRow>()
        : null;
      if (!finding) return c.answer(c.t('finding_missing', { id: rest }), { show_alert: true });

      const out = await runPassiveProbe(c.env.DB, finding, c.userId ?? 0);
      await c.answer(`Verdict: ${out.nextStatus}`);
      return c.edit(
        `<b>🔄 Retest #${id} — ${statusBadge(out.nextStatus)}</b>\n` +
          `Finding: <b>${escapeHtml(finding.title)}</b>\n` +
          `Target: <code>${escapeHtml(finding.target_url)}</code>\n` +
          `Detail: ${escapeHtml(out.detail)}\n` +
          `Evidence SHA-256: <code>${escapeHtml(out.evidenceHash)}</code>`,
        { rows: findingButtons(id) },
      );
    });

    r.onCallbackPrefix('rl:attest:', async (c, { rest }) => {
      if (!(await isChatAdmin(c))) return c.answer(c.t('admins_only'), { show_alert: true });
      const id = Number(rest);
      const finding = Number.isInteger(id) && id > 0
        ? await c.env.DB
            .prepare('SELECT id, title, severity, check_kind, target_url, status, baseline_hash, last_hash, last_detail, created_by, created_at, checked_at FROM rl_findings WHERE id = ?')
            .bind(id)
            .first<FindingRow>()
        : null;
      if (!finding) return c.answer(c.t('finding_missing', { id: rest }), { show_alert: true });

      const env = envOf<LedgerEnv>(c);
      const key = env.LAB_INGEST_SECRET || env.TELEGRAM_WEBHOOK_SECRET || '';
      const { markdown } = await buildAttestation(c.env.DB, c.env.CACHE, finding, c.userId ?? 0, key);
      await c.answer();
      return c.reply(`<pre>${escapeHtml(markdown)}</pre>`);
    });

    r.onCallbackPrefix('rl:del:', async (c, { rest }) => {
      if (!(await isChatAdmin(c))) return c.answer(c.t('admins_only'), { show_alert: true });
      const id = Number(rest);
      if (!Number.isInteger(id) || id <= 0) return c.answer(c.t('finding_missing', { id: rest }), { show_alert: true });
      await c.env.DB.batch([
        c.env.DB.prepare('DELETE FROM rl_runs WHERE finding_id = ?').bind(id),
        c.env.DB.prepare('DELETE FROM rl_findings WHERE id = ?').bind(id),
      ]);
      await recordAudit(c.env.DB, c.userId ?? 0, 'finding_del', `#${id}`);
      await c.answer();
      return c.edit(c.t('finding_deleted', { id }));
    });

    r.onCallbackPrefix('rl:page:', async (c, { rest }) => {
      if (!(await isChatAdmin(c))) return c.answer(c.t('admins_only'), { show_alert: true });
      const page = Number(rest);
      await c.answer();
      return renderFindingsPage(c, Number.isInteger(page) && page >= 0 ? page : 0, true);
    });
  },

  routes: [
    {
      method: 'POST',
      path: '/lab-finding',
      handler: async (req, env) => {
        const lEnv = env as LedgerEnv;
        const secret = lEnv.LAB_INGEST_SECRET || lEnv.TELEGRAM_WEBHOOK_SECRET || '';
        if (!secret) throw new HttpError(401, 'Lab ingest secret is not configured.');

        const tsHeader = req.headers.get('X-Lab-Timestamp') ?? '';
        const nonce = req.headers.get('X-Lab-Nonce') ?? '';
        const sigHeader = (req.headers.get('X-Lab-Signature') ?? '').replace(/^sha256=/i, '').toLowerCase();
        if (!/^\d{9,12}$/.test(tsHeader) || !/^[A-Za-z0-9_-]{8,64}$/.test(nonce) || !sigHeader) {
          throw new HttpError(401, 'Missing or malformed lab authentication headers.');
        }

        const now = nowSec();
        if (Math.abs(now - Number(tsHeader)) > 300) {
          throw new HttpError(401, 'Stale lab ingest timestamp.');
        }

        const allowed = await rateLimit(env.DB, 'rl:lab_ingest', 30, 60);
        if (!allowed) throw new HttpError(429, 'Lab ingest rate limit exceeded.');

        const rawBody = await readLimitedText(req, MAX_LAB_BYTES);
        const expectedSig = hex(await hmacSha256(secret, `${tsHeader}.${nonce}.${rawBody}`));
        if (!safeEqual(expectedSig, sigHeader)) {
          throw new HttpError(401, 'Invalid lab HMAC signature.');
        }

        const nonceRes = await env.DB
          .prepare('INSERT INTO rl_nonces (nonce, expires_at) VALUES (?, ?) ON CONFLICT(nonce) DO NOTHING')
          .bind(nonce, now + 600)
          .run();
        if ((nonceRes.meta.changes ?? 0) !== 1) {
          throw new HttpError(401, 'Replayed lab nonce.');
        }

        let body: { severity?: unknown; checkKind?: unknown; url?: unknown; title?: unknown };
        try {
          body = JSON.parse(rawBody) as { severity?: unknown; checkKind?: unknown; url?: unknown; title?: unknown };
        } catch {
          throw new HttpError(400, 'Body is not valid JSON.');
        }

        let severity;
        let checkKind;
        let scoped;
        try {
          severity = parseSeverity(String(body.severity ?? ''));
          checkKind = parseCheckKind(String(body.checkKind ?? ''));
          scoped = await assertTargetInScope(env.DB, String(body.url ?? ''), 0, now);
        } catch (err) {
          const msg = err instanceof UserError ? err.userMessage : 'Invalid or out-of-scope lab finding.';
          const status = /scope|public/i.test(msg) ? 403 : 400;
          throw new HttpError(status, msg);
        }

        const title = String(body.title ?? '').trim().slice(0, 120);
        if (!title) throw new HttpError(400, 'title is required.');

        const baselineHash = await sha256Hex(`${checkKind}|${scoped.url}|open|${now}`);
        const inserted = await env.DB
          .prepare(
            'INSERT INTO rl_findings (title, severity, check_kind, target_url, status, baseline_hash, created_by, created_at) ' +
              "VALUES (?, ?, ?, ?, 'open', ?, 0, ?) RETURNING id",
          )
          .bind(title, severity, checkKind, scoped.url, baselineHash, now)
          .first<{ id: number }>();

        await recordAudit(env.DB, 0, 'lab_ingest', scoped.url, `${severity}/${checkKind}`, now);
        return json({ ok: true, id: inserted?.id ?? 0, url: scoped.url, baselineHash });
      },
    },
  ],

  endpoints: {
    retestDashboard: defineEndpoint('retestDashboard', async (_input: Record<string, unknown>, c: EndpointContext) => {
      if (!list(c.env.ADMIN_CHAT_IDS).includes(String(c.user.id))) {
        throw new HttpError(403, 'Admins only — confidential engagement data.');
      }
      const [scope, findings] = await Promise.all([
        c.env.DB.prepare('SELECT domain, note FROM rl_scope ORDER BY domain ASC').all<{ domain: string; note: string }>(),
        c.env.DB
          .prepare('SELECT id, title, severity, check_kind, target_url, status, baseline_hash, last_hash, last_detail, checked_at FROM rl_findings ORDER BY id DESC LIMIT 30')
          .all<FindingRow>(),
      ]);
      return { ok: true, scope: scope.results, findings: findings.results };
    }),
    retestAction: defineEndpoint('retestAction', async (input: Record<string, unknown>, c: EndpointContext) => {
      if (!list(c.env.ADMIN_CHAT_IDS).includes(String(c.user.id))) {
        throw new HttpError(403, 'Admins only — confidential engagement data.');
      }
      const action = String(input.action ?? '');
      const id = Number(input.id ?? 0);
      if (!Number.isInteger(id) || id <= 0) throw new HttpError(400, 'Valid finding id required.');
      const finding = await c.env.DB
        .prepare('SELECT id, title, severity, check_kind, target_url, status, baseline_hash, last_hash, last_detail, created_by, created_at, checked_at FROM rl_findings WHERE id = ?')
        .bind(id)
        .first<FindingRow>();
      if (!finding) throw new HttpError(404, 'Finding not found.');

      try {
        if (action === 'retest') {
          return { ok: true, ...(await runPassiveProbe(c.env.DB, finding, c.user.id)) };
        }
        if (action === 'attest') {
          const env = envOf<LedgerEnv>(c);
          const key = env.LAB_INGEST_SECRET || env.TELEGRAM_WEBHOOK_SECRET || '';
          return { ok: true, ...(await buildAttestation(c.env.DB, c.env.CACHE, finding, c.user.id, key)) };
        }
      } catch (err) {
        if (err instanceof UserError) throw new HttpError(400, err.userMessage);
        throw err;
      }
      throw new HttpError(400, 'Unknown action.');
    }),
  },

  tasks: {
    regressionAlert: sendRegressionAlert,
  },

  schedules: {
    '0 */6 * * *': async (c) => { await watchRegressions(c); },
  },

  privacy: {
    tr: 'Retest Ledger yalnızca yetkili test kapsamını, yönetici gizli bulgularını, pasif HTTP doğrulama SHA-256 özetlerini ve denetim kayıtlarını saklar; /forget kullanıcı verilerinizi siler.',
    en: 'Retest Ledger stores only authorized engagement scope domains, admin-only confidential findings, passive HTTP retest SHA-256 hashes, and audit logs; /forget deletes your records.',
  },

  async forget(db, userId) {
    await db.batch([
      db.prepare('DELETE FROM rl_runs WHERE actor_id = ? OR finding_id IN (SELECT id FROM rl_findings WHERE created_by = ?)').bind(userId, userId),
      db.prepare('DELETE FROM rl_audit_log WHERE actor_id = ? OR target IN (SELECT target_url FROM rl_findings WHERE created_by = ?)').bind(userId, userId),
      db.prepare('DELETE FROM rl_findings WHERE created_by = ?').bind(userId),
      db.prepare('DELETE FROM rl_scope WHERE added_by = ?').bind(userId),
    ]);
  },

  async cleanup(c) {
    const now = nowSec();
    const keep30d = now - 30 * 86_400;
    const [runs, audit, nonces] = await c.env.DB.batch([
      c.env.DB.prepare('DELETE FROM rl_runs WHERE created_at < ?').bind(keep30d),
      c.env.DB.prepare('DELETE FROM rl_audit_log WHERE created_at < ?').bind(keep30d),
      c.env.DB.prepare('DELETE FROM rl_nonces WHERE expires_at <= ?').bind(now),
    ]);
    return {
      runs: runs?.meta.changes ?? 0,
      audit: audit?.meta.changes ?? 0,
      nonces: nonces?.meta.changes ?? 0,
    };
  },
});

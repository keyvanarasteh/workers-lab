import {
  defineEndpoint, defineModule, escapeHtml, guarded, HttpError, isGlobalAdmin, list, log, rateLimit,
  type AppContext, type BotContext, type EndpointContext, type Middleware,
} from '@workers-lab/engine';
import { adminPage } from './admin';
import { aiFix } from './ai';
import { normalizeScopeEntry } from './batch';
import { compareText, fixText } from './compare';
import { cellsOf, counts, findingText, matrixText, runLine } from './format';
import { agentKeyFor, ingest, processBatch } from './ingest';
import { en, tr } from './locales';
import { mcp, mcpMethodNotAllowed } from './mcp';
import { runButtons } from './notify';
import {
  addScope, audit, cleanupOld, deleteRun, digestCounts, forgetAdmin, getFinding, getRun, listAudit, listFindings, listRuns,
  listScope, previousRun, removeScope, setTriage, TRIAGE, type Triage,
} from './store';

const RUN_ID_RE = /^[a-f0-9]{12}$/;
const TRIAGE_CODES: Record<string, Triage> = { c: 'confirmed', f: 'false_positive', p: 'public' };
/** The Mini App upload goes through the engine's endpoint body cap (16 KB); bigger batches use the signed route. */
const UPLOAD_MAX = 16_000;

/**
 * Admins in ADMIN_CHAT_IDS only, and only in their private chat with the bot: findings and the audit log
 * must never be posted into a group, even when an admin types the command there.
 */
function privateOwner(): Middleware {
  return async (c, next) => {
    if (!isGlobalAdmin(c)) {
      await c.reply(c.t('admins_only'));
      return;
    }
    if (!c.isPrivate) {
      await c.reply(c.t('private_only'));
      return;
    }
    await next();
  };
}
const admin = (h: Parameters<typeof guarded>[1]) => guarded(privateOwner(), h);

// ── commands ────────────────────────────────────────────────────────────────────────────────────────────────

async function scopeCommand(c: AppContext, args: string): Promise<unknown> {
  const [sub, raw] = args.trim().split(/\s+/, 2);
  const actor = c.userId ?? 0;
  if (sub === 'list' || !sub) {
    const hosts = await listScope(c.env.DB);
    return c.reply(hosts.length ? c.t('scope_list', { items: hosts.map((h) => `• <code>${escapeHtml(h)}</code>`).join('\n') }) : c.t('scope_empty'));
  }
  if ((sub !== 'add' && sub !== 'remove') || !raw) return c.reply(c.t('scope_usage'));
  const host = normalizeScopeEntry(raw);
  if (!host) {
    await audit(c.env.DB, actor, `scope_${sub}`, raw.slice(0, 100), 'BAD_SCOPE');
    return c.reply(c.t('scope_bad'));
  }
  if (sub === 'add') {
    await addScope(c.env.DB, host, actor);
    await audit(c.env.DB, actor, 'scope_add', host, 'ok');
    return c.reply(c.t('scope_added', { host: escapeHtml(host) }));
  }
  const removed = await removeScope(c.env.DB, host);
  await audit(c.env.DB, actor, 'scope_remove', host, removed ? 'ok' : 'NOT_FOUND');
  return c.reply(c.t(removed ? 'scope_removed' : 'scope_missing', { host: escapeHtml(host) }));
}

async function showMatrix(c: AppContext, runId: string): Promise<unknown> {
  const admin = c.userId ?? 0;
  const run = RUN_ID_RE.test(runId) ? await getRun(c.env.DB, admin, runId) : null;
  if (!run) return c.reply(c.t('run_missing'));
  return c.replyWithKeyboard(matrixText(run), runButtons(c.env, run, (k) => c.t(k)));
}

async function showCritical(c: AppContext, runId: string): Promise<unknown> {
  const admin = c.userId ?? 0;
  const findings = (RUN_ID_RE.test(runId) ? await listFindings(c.env.DB, admin, runId) : []).filter((f) => f.severity === 'high');
  if (!findings.length) return c.reply(c.t('no_critical'));
  for (const f of findings.slice(0, 5)) {
    await c.replyWithKeyboard(findingText(f), triageButtons(f.id, (k) => c.t(k)));
  }
  if (findings.length > 5) await c.reply(c.t('more_critical', { n: String(findings.length - 5), run: escapeHtml(runId) }));
  return null;
}

function triageButtons(id: number, t: (k: string) => string) {
  return [
    [
      { text: t('btn_confirm'), data: `ad:t:${id}:c` },
      { text: t('btn_fp'), data: `ad:t:${id}:f` },
      { text: t('btn_public'), data: `ad:t:${id}:p` },
    ],
    [{ text: t('btn_fix'), data: `ad:x:${id}` }],
  ];
}

/** `/compare` alone compares the admin's two latest runs; `/compare <id> <id>` any two of them, ordered by date. */
async function compareCommand(c: AppContext, args: string): Promise<unknown> {
  const me = c.userId ?? 0;
  const ids = args.trim().split(/\s+/).filter(Boolean);
  let pair;
  if (ids.length === 0) {
    const latest = await listRuns(c.env.DB, me, 2);
    if (latest.length < 2) return c.reply(c.t('compare_need_two'));
    pair = [latest[1]!, latest[0]!];
  } else if (ids.length === 2 && ids.every((id) => RUN_ID_RE.test(id))) {
    const [x, y] = await Promise.all(ids.map((id) => getRun(c.env.DB, me, id)));
    if (!x || !y) return c.reply(c.t('run_missing'));
    pair = x.created_at <= y.created_at ? [x, y] : [y, x];
  } else {
    return c.reply(c.t('usage_compare'));
  }
  await audit(c.env.DB, me, 'compare', `${pair[0]!.id}>${pair[1]!.id}`, 'ok');
  return c.reply(compareText(pair[0]!, pair[1]!));
}

async function showFix(c: AppContext, id: number): Promise<unknown> {
  const f = await getFinding(c.env.DB, c.userId ?? 0, id);
  if (!f) return c.reply(c.t('finding_missing'));
  const ai = await aiFix(c.env, f, c.locale);
  return c.reply(fixText(f, c.locale, ai));
}

// ── Mini App endpoints (signed init data; admins in ADMIN_CHAT_IDS only) ───────────────────────────────────

function adminOf(c: EndpointContext): number {
  if (!list(c.env.ADMIN_CHAT_IDS).includes(String(c.user.id))) throw new HttpError(403, 'Admins only');
  return c.user.id;
}

const runIdOf = (input: Record<string, unknown>): string => {
  const id = String(input.run ?? '');
  if (!RUN_ID_RE.test(id)) throw new HttpError(400, 'Bad run id');
  return id;
};

const epRuns = defineEndpoint('ad_runs', async (_input: Record<string, unknown>, c: EndpointContext) => {
  const admin = adminOf(c);
  const runs = await listRuns(c.env.DB, admin, 20);
  return { runs: runs.map((r) => ({ id: r.id, label: r.label, hosts: r.target_hosts, created_at: r.created_at, counts: counts(r) })) };
});

const epMatrix = defineEndpoint('ad_matrix', async (input: Record<string, unknown>, c: EndpointContext) => {
  const admin = adminOf(c);
  const run = await getRun(c.env.DB, admin, runIdOf(input));
  if (!run) throw new HttpError(404, 'Run not found');
  const findings = await listFindings(c.env.DB, admin, run.id);
  return {
    run: { id: run.id, label: run.label, hosts: run.target_hosts, created_at: run.created_at, roles: JSON.parse(run.roles_json), counts: counts(run) },
    cells: cellsOf(run),
    findings: findings.map((f) => ({ ...f, evidence: JSON.parse(f.evidence_json) as unknown, evidence_json: undefined })),
  };
});

const epTriage = defineEndpoint('ad_triage', async (input: Record<string, unknown>, c: EndpointContext) => {
  const admin = adminOf(c);
  const id = Number(input.id);
  const state = String(input.triage ?? '');
  if (!Number.isInteger(id) || !(TRIAGE as readonly string[]).includes(state)) throw new HttpError(400, 'Bad triage');
  if (!(await setTriage(c.env.DB, admin, id, state as Triage))) throw new HttpError(404, 'Finding not found');
  await audit(c.env.DB, admin, 'triage', `#${id}`, state);
  return { ok: true };
});

const epScope = defineEndpoint('ad_scope', async (_input: Record<string, unknown>, c: EndpointContext) => {
  adminOf(c);
  return { scope: await listScope(c.env.DB) };
});

const epRejections = defineEndpoint('ad_rejections', async (_input: Record<string, unknown>, c: EndpointContext) => {
  const admin = adminOf(c);
  return { rows: await listAudit(c.env.DB, admin, 20, true) };
});

const epUpload = defineEndpoint('ad_upload', async (input: Record<string, unknown>, c: EndpointContext) => {
  const admin = adminOf(c);
  if (!(await rateLimit(c.env.DB, `ad-ingest:${admin}`, 10, 3600))) throw new HttpError(429, 'At most 10 batches per hour');
  // The Mini App sends the parsed object (no string escaping), so the engine's 16 KB body cap fits ~16 KB of batch.
  const raw = input.batch;
  if (raw === undefined || raw === null || raw === '') throw new HttpError(400, 'Paste a batch first.');
  const text = typeof raw === 'string' ? raw : JSON.stringify(raw);
  if (text.length > UPLOAD_MAX) throw new HttpError(413, 'Paste a batch under 16 KB here; send bigger ones with the agent (--send).');
  const r = await processBatch(c.env.DB, admin, text, 'miniapp');
  return r.ok ? { ok: true, run: r.runId, counts: r.counts } : { ok: false, code: r.code, message: r.message };
});

// ── schedules ──────────────────────────────────────────────────────────────────────────────────────────────

/** Daily, at the engine's cleanup cron: one digest per admin with new findings of the last 24 hours. */
export async function dailyDigest(c: BotContext): Promise<void> {
  for (const row of await digestCounts(c.env.DB)) {
    if (!list(c.env.ADMIN_CHAT_IDS).includes(String(row.admin_id))) continue;
    try {
      await c.api.sendMessage({
        chat_id: row.admin_id,
        text: `📋 <b>AuthDiff</b> — 24h: ${row.high} high, ${row.medium} medium new findings. /runs`,
        parse_mode: 'HTML',
      });
    } catch (e) {
      log('warn', 'authdiff digest failed', { error: String(e) });
    }
  }
}

export default defineModule({
  name: 'authdiff',
  commands: [
    { command: 'roe', description: { tr: 'Angajman kuralları', en: 'Rules of engagement' }, admin: true },
    { command: 'scope', description: { tr: 'Kapsam: add / list / remove', en: 'Scope: add / list / remove' }, admin: true },
    { command: 'runs', description: { tr: 'Son çalıştırmalar', en: 'Latest runs' }, admin: true },
    { command: 'matrix', description: { tr: 'Rol × uç nokta matrisi', en: 'Role × endpoint matrix' }, admin: true },
    { command: 'finding', description: { tr: 'Bir bulgunun kartı', en: 'One finding card' }, admin: true },
    { command: 'compare', description: { tr: 'Düzeltme sonrası tekrar test: iki çalıştırmayı karşılaştır', en: 'Retest: compare two runs' }, admin: true },
    { command: 'fix', description: { tr: 'Bir bulgu için düzeltme önerisi', en: 'Fix advice for one finding' }, admin: true },
    { command: 'logs', description: { tr: 'Kayıt defteri', en: 'Audit log' }, admin: true },
    { command: 'agentkey', description: { tr: 'Yerel ajanın imza anahtarı', en: 'Signing key for the local agent' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('roe', admin((c) => c.reply(c.t('roe'))));
    r.onCommand('scope', admin((c, cmd) => scopeCommand(c, cmd.args)));
    r.onCommand('runs', admin(async (c) => {
      const runs = await listRuns(c.env.DB, c.userId ?? 0, 10);
      if (!runs.length) return c.reply(c.t('runs_empty'));
      return c.replyWithKeyboard(
        `${c.t('runs_title')}\n${runs.map(runLine).join('\n')}`,
        runs.slice(0, 5).map((run) => [{ text: `🗺 ${run.id}`, data: `ad:m:${run.id}` }]),
      );
    }));
    r.onCommand('matrix', admin((c, cmd) => (cmd.args.trim() ? showMatrix(c, cmd.args.trim()) : c.reply(c.t('usage_matrix')))));
    r.onCommand('finding', admin(async (c, cmd) => {
      const id = Number(cmd.args.trim());
      if (!Number.isInteger(id) || id <= 0) return c.reply(c.t('usage_finding'));
      const f = await getFinding(c.env.DB, c.userId ?? 0, id);
      if (!f) return c.reply(c.t('finding_missing'));
      return c.replyWithKeyboard(findingText(f), triageButtons(f.id, (k) => c.t(k)));
    }));
    r.onCommand('compare', admin((c, cmd) => compareCommand(c, cmd.args)));
    r.onCommand('fix', admin((c, cmd) => {
      const id = Number(cmd.args.trim());
      return Number.isInteger(id) && id > 0 ? showFix(c, id) : c.reply(c.t('usage_fix'));
    }));
    r.onCommand('logs', admin(async (c) => {
      const rows = await listAudit(c.env.DB, c.userId ?? 0, 15);
      if (!rows.length) return c.reply(c.t('logs_empty'));
      const lines = rows.map((a) => {
        const at = new Date(a.created_at * 1000).toISOString().slice(5, 16).replace('T', ' ');
        return `${at} · ${escapeHtml(a.action)} · ${escapeHtml(a.target ?? '-')} · <b>${escapeHtml(a.result)}</b>`;
      });
      return c.reply(`${c.t('logs_title')}\n${lines.join('\n')}`);
    }));

    r.onCommand('agentkey', admin(async (c) => {
      const master = (c.env as { AUTHDIFF_AGENT_KEY?: string }).AUTHDIFF_AGENT_KEY;
      if (!master) return c.reply(c.t('agentkey_closed'));
      const key = await agentKeyFor(master, String(c.userId));
      await audit(c.env.DB, c.userId ?? 0, 'agent_key', null, 'ok');
      return c.reply(c.t('agentkey', { key, id: String(c.userId) }));
    }));

    r.onCallbackPrefix('ad:', async (c, { rest }) => {
      if (!isGlobalAdmin(c)) return c.answer(c.t('admins_only'), { show_alert: true });
      if (!c.isPrivate) return c.answer(c.t('private_only'), { show_alert: true });
      const [kind, id, extra] = rest.split(':');
      const me = c.userId ?? 0;
      await c.answer();
      if (kind === 'm' && id) return showMatrix(c, id);
      if (kind === 'c' && id) return showCritical(c, id);
      if (kind === 'x' && id && /^[0-9]{1,12}$/.test(id)) return showFix(c, Number(id));
      if (kind === 'r' && id && RUN_ID_RE.test(id)) {
        const run = await getRun(c.env.DB, me, id);
        if (!run) return c.reply(c.t('run_missing'));
        const prev = await previousRun(c.env.DB, me, run);
        if (!prev) return c.reply(c.t('compare_need_two'));
        await audit(c.env.DB, me, 'compare', `${prev.id}>${run.id}`, 'ok');
        return c.reply(compareText(prev, run));
      }
      if (kind === 'd' && id && RUN_ID_RE.test(id)) {
        return c.replyWithKeyboard(c.t('confirm_delete'), [[{ text: c.t('btn_yes_delete'), data: `ad:dy:${id}` }]]);
      }
      if (kind === 'dy' && id && RUN_ID_RE.test(id)) {
        const ok = await deleteRun(c.env.DB, me, id);
        await audit(c.env.DB, me, 'delete_run', id, ok ? 'ok' : 'NOT_FOUND');
        return c.reply(c.t(ok ? 'run_deleted' : 'run_missing'));
      }
      if (kind === 't' && id && extra && Object.hasOwn(TRIAGE_CODES, extra)) {
        const state = TRIAGE_CODES[extra]!;
        const fid = Number(id);
        const ok = Number.isInteger(fid) && (await setTriage(c.env.DB, me, fid, state));
        await audit(c.env.DB, me, 'triage', `#${id}`, ok ? state : 'NOT_FOUND');
        return c.reply(ok ? c.t('triage_saved', { state }) : c.t('finding_missing'));
      }
      return null;
    });
  },
  routes: [
    { method: 'POST', path: '/ingest', handler: ingest },
    { method: 'POST', path: '/mcp', handler: mcp },
    { method: 'GET', path: '/mcp', handler: mcpMethodNotAllowed },
    { method: 'DELETE', path: '/mcp', handler: mcpMethodNotAllowed },
    { method: 'GET', path: '/admin', handler: adminPage },
  ],
  endpoints: {
    ad_runs: epRuns, ad_matrix: epMatrix, ad_triage: epTriage, ad_scope: epScope, ad_rejections: epRejections, ad_upload: epUpload,
  },
  schedules: { '0 3 * * *': dailyDigest },
  privacy: {
    tr: 'AuthDiff yalnızca yöneticilerin kapsam listesini, çalıştırma özetlerini (durum, uzunluk, anahtar adları, SHA-256), bulguları ve kayıt defterini saklar; 30 günde silinir.',
    en: 'AuthDiff stores only the admins\' scope list, run summaries (status, length, key names, SHA-256), findings and the audit log; deleted after 30 days.',
  },
  async forget(db, userId) {
    await forgetAdmin(db, userId);
  },
  async cleanup(c) {
    return cleanupOld(c.env.DB);
  },
});

export { scopeCommand };

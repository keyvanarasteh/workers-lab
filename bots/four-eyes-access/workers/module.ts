import {
  contextFor, defineEndpoint, defineModule, escapeHtml, guarded, HttpError, isGlobalAdmin, json, log, nowSec,
  ownerOnly, rateLimit, TelegramError, toResponse, UserError,
  type AppContext, type BotApi, type Env, type EndpointContext, type TaskContext,
} from '@workers-lab/engine';
import {
  activeGrant, adminIds, answerSession, APPROVALS_NEEDED, audit, cancelRequest, createRequest, expireGrant, forgetUser,
  getRequest, listResources, myRequests, panicRevokeAll, parseId, parseRequestArgs, parseResourceArgs,
  parseResourceName, parseSessionEvent, pendingRequests, recordSession, revokeRequest, sweepExpired,
  verifySignature, vote, type AccessRequest,
} from './logic';
import { en, tr } from './locales';

/** Your servers sign login/session events with this secret: `wrangler secret put FE_EVENT_SECRET` (32+ chars). */
interface FeEnv { FE_EVENT_SECRET?: string }

const fill = (s: string | undefined, vars: Record<string, string | number>) =>
  (s ?? '').replace(/\{(\w+)\}/g, (_, k: string) => String(vars[k] ?? ''));
const utc = (sec: number) => new Date(sec * 1000).toISOString().slice(0, 16).replace('T', ' ');

const approvers = (env: Env) => adminIds(env.ADMIN_CHAT_IDS);

function requestCard(r: AccessRequest): string {
  return `<b>#${r.id}</b> ${escapeHtml(r.resource)} · ${r.minutes} min · <i>${escapeHtml(r.status)}</i>\n` +
    `👤 <code>${r.requester_id}</code> — ${escapeHtml(r.reason)}`;
}

const voteRows = (id: number) => [[{ text: en.btn_approve!, data: `fe:ok:${id}` }, { text: en.btn_deny!, data: `fe:no:${id}` }]];

/** Sends to one chat; a blocked bot or a missing chat is logged, flood control is returned to the caller. */
async function sendTo(api: BotApi, chatId: number, text: string, rows?: { text: string; data: string }[][]): Promise<void> {
  try {
    await api.sendMessage({
      chat_id: chatId, text, parse_mode: 'HTML',
      ...(rows ? { reply_markup: { inline_keyboard: rows.map((row) => row.map((b) => ({ text: b.text, callback_data: b.data }))) } } : {}),
    });
  } catch (err) {
    if (err instanceof TelegramError && err.retryAfter) throw err;
    log('warn', 'four-eyes send failed', { chatId, error: String(err) });
  }
}

// ---------------------------------------------------------------- background tasks (Queues, max_retries 0)

/** Every approver except the requester gets the request with Approve / Deny buttons. */
export async function notifyApprovers(input: { requestId: number }, c: TaskContext): Promise<void> {
  const r = await getRequest(c.env.DB, input.requestId);
  if (!r || r.status !== 'pending') return;
  const text = `🔐 <b>Access request</b> (needs ${APPROVALS_NEEDED} approvals)\n${requestCard(r)}`;
  for (const id of approvers(c.env).filter((a) => a !== r.requester_id).slice(0, 20)) {
    try {
      await sendTo(c.api, id, text, voteRows(r.id));
    } catch (err) {
      if (err instanceof TelegramError && err.retryAfter) return c.enqueue('notify_approvers', input, { delay: err.retryAfter });
    }
  }
}

/** Queued with a delay of the grant's length; closes it and tells the user. Early delivery re-queues the rest. */
export async function expireTask(input: { requestId: number }, c: TaskContext): Promise<void> {
  const now = nowSec();
  const r = await getRequest(c.env.DB, input.requestId);
  if (!r || r.status !== 'approved' || r.expires_at === null) return;
  if (r.expires_at > now) return c.enqueue('expire', input, { delay: r.expires_at - now });
  const ended = await expireGrant(c.env.DB, now, r.id);
  if (ended) await sendTo(c.api, ended.requester_id, fill(en.expired_user, { id: ended.id, resource: escapeHtml(ended.resource) }));
}

/** Tells every approver that something went wrong (panic, a session without a grant). */
export async function alertApprovers(input: { text: string }, c: TaskContext): Promise<void> {
  for (const id of approvers(c.env).slice(0, 20)) {
    try {
      await sendTo(c.api, id, input.text);
    } catch (err) {
      if (err instanceof TelegramError && err.retryAfter) return c.enqueue('alert_approvers', input, { delay: err.retryAfter });
    }
  }
}

async function afterVote(c: AppContext, result: Awaited<ReturnType<typeof vote>>): Promise<void> {
  const r = result.request;
  if (result.kind === 'recorded') {
    await c.answer(fill(c.t('vote_recorded'), { n: result.approvals }));
    return;
  }
  if (result.kind === 'denied') {
    await c.answer(fill(c.t('vote_denied'), { id: r.id }));
    await c.edit(`${requestCard(r)}\n❌ denied`);
    await sendTo(c.api, r.requester_id, fill(en.denied_user, { id: r.id, resource: escapeHtml(r.resource) }));
    return;
  }
  await c.answer(fill(c.t('vote_granted'), { id: r.id }));
  await c.edit(`${requestCard(r)}\n✅ granted until ${utc(r.expires_at!)} UTC`);
  await sendTo(c.api, r.requester_id, fill(en.granted_user, { id: r.id, resource: escapeHtml(r.resource), until: utc(r.expires_at!) }),
    [[{ text: en.btn_panic!, data: `fe:panic:${r.id}` }]]);
  await c.core.enqueue('expire', { requestId: r.id }, { delay: r.minutes * 60 });
}

async function doPanic(c: AppContext, why: string): Promise<void> {
  if (c.userId === null) throw new UserError('User required.');
  const ended = await panicRevokeAll(c.env.DB, nowSec(), c.userId, why);
  await c.core.enqueue('alert_approvers', {
    text: `🚨 <b>Panic</b> from <code>${c.userId}</code> (${escapeHtml(why)}). Ended: ` +
      (ended.length ? ended.map((r) => `#${r.id} ${escapeHtml(r.resource)}`).join(', ') : 'nothing active') + '. Check /audit.',
  });
  await c.reply(fill(c.t('panic_done'), { n: ended.length }));
}

// ---------------------------------------------------------------- HTTP: signed events from your own servers

/** Reads and verifies one signed JSON request; 401 for a bad signature, 503 when no secret is set. */
async function signedBody(req: Request, env: Env): Promise<unknown> {
  const secret = (env as Env & FeEnv).FE_EVENT_SECRET;
  if (!secret) throw new HttpError(503, 'Event ingest is not configured');
  if (!(await rateLimit(env.DB, 'fe:ingest', 120, 60))) throw new HttpError(429, 'Too many requests', { 'retry-after': '60' });
  const raw = await req.text();
  if (raw.length > 4096) throw new HttpError(413, 'Body too large');
  const ok = await verifySignature(secret, nowSec(), req.headers.get('x-fe-timestamp'), req.headers.get('x-fe-signature'), raw);
  if (!ok) throw new HttpError(401, 'Bad signature');
  try { return JSON.parse(raw); } catch { throw new HttpError(400, 'Body is not valid JSON'); }
}

const asHttp = (e: unknown) => (e instanceof UserError ? new HttpError(400, e.message) : e);

/** POST /m/four-eyes-access/session — a login happened; ask the user whether it was them. */
export async function sessionRoute(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  try {
    const ev = parseSessionEvent(await signedBody(req, env));
    const now = nowSec();
    const rec = await recordSession(env.DB, now, ev);
    if (!rec) throw new HttpError(409, 'Replay: nonce already used');
    const c = contextFor(env, ctx);
    await sendTo(c.api, ev.user_id,
      `🔑 New session on <b>${escapeHtml(ev.resource)}</b> from <code>${escapeHtml(ev.source)}</code> at ${utc(now)} UTC` +
      (rec.hadGrant ? '.' : '\n⚠️ You have <b>no active grant</b> for this resource.'),
      [[{ text: en.btn_its_me!, data: `fe:me:${ev.nonce}` }, { text: en.btn_panic!, data: `fe:bad:${ev.nonce}` }]]);
    if (!rec.hadGrant) {
      await c.enqueue('alert_approvers', {
        text: `⚠️ Session on <b>${escapeHtml(ev.resource)}</b> by <code>${ev.user_id}</code> from <code>${escapeHtml(ev.source)}</code> with <b>no active grant</b>.`,
      });
    }
    return json({ ok: true, had_grant: rec.hadGrant }, { status: 202 });
  } catch (e) {
    return toResponse(asHttp(e));
  }
}

/** POST /m/four-eyes-access/check — the enforcement point asks: may this user use this resource now? */
export async function checkRoute(req: Request, env: Env): Promise<Response> {
  try {
    const body = (await signedBody(req, env)) as Record<string, unknown>;
    const userId = Number(body.user_id);
    if (!Number.isSafeInteger(userId) || userId <= 0) throw new UserError('user_id must be a Telegram user id');
    const resource = parseResourceName(String(body.resource ?? ''));
    const now = nowSec();
    const grant = await activeGrant(env.DB, now, userId, resource);
    await audit(env.DB, now, userId, grant ? 'check_allowed' : 'check_denied', { resource, requestId: grant?.id });
    return json({ allowed: Boolean(grant), request_id: grant?.id ?? null, expires_at: grant?.expires_at ?? null });
  } catch (e) {
    return toResponse(asHttp(e));
  }
}

const myAccess = defineEndpoint('myAccess', async (_input: Record<string, unknown>, c: EndpointContext) => {
  const now = nowSec();
  const rows = await myRequests(c.env.DB, c.user.id, 20);
  return {
    active: rows.filter((r) => r.status === 'approved' && (r.expires_at ?? 0) > now),
    pending: rows.filter((r) => r.status === 'pending'),
    history: rows.filter((r) => !['pending', 'approved'].includes(r.status)).slice(0, 10),
  };
});

// ---------------------------------------------------------------- module

const owner = ownerOnly();

export default defineModule({
  name: 'four-eyes-access',
  commands: [
    { command: 'resources', description: { tr: 'İstenebilir kaynaklar', en: 'Requestable resources' } },
    { command: 'request', description: { tr: 'Erişim iste: /request kaynak dk gerekçe', en: 'Ask for access: /request resource min reason' } },
    { command: 'mine', description: { tr: 'Taleplerim ve erişimlerim', en: 'My requests and grants' } },
    { command: 'withdraw', description: { tr: 'Bekleyen talebi iptal et', en: 'Cancel a pending request' } },
    { command: 'panic', description: { tr: 'Tüm erişimlerimi hemen kapat', en: 'End all my access now' } },
    { command: 'pending', description: { tr: 'Bekleyen talepler', en: 'Pending requests' }, admin: true },
    { command: 'addresource', description: { tr: 'Kaynak ekle', en: 'Add a resource' }, admin: true },
    { command: 'delresource', description: { tr: 'Kaynak kaldır', en: 'Remove a resource' }, admin: true },
    { command: 'revoke', description: { tr: 'Erişimi geri al', en: 'Revoke a grant' }, admin: true },
    { command: 'audit', description: { tr: 'Denetim kaydı', en: 'Audit log' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('resources', async (c) => {
      const list = await listResources(c.env.DB);
      if (!list.length) return c.reply(c.t('res_empty'));
      return c.reply(`${c.t('res_title')}\n\n${list.map((x) => `• <b>${escapeHtml(x.name)}</b> (≤ ${x.max_minutes} min) — ${escapeHtml(x.description)}`).join('\n')}`);
    });

    r.onCommand('request', async (c, cmd) => {
      if (c.userId === null) throw new UserError('User required.');
      if (!c.isPrivate) throw new UserError('Ask for access in a private chat with the bot.');
      const row = await createRequest(c.env.DB, nowSec(), approvers(c.env), c.userId, parseRequestArgs(cmd.args));
      await c.core.enqueue('notify_approvers', { requestId: row.id });
      return c.reply(fill(c.t('req_sent'), { id: row.id, resource: escapeHtml(row.resource), minutes: row.minutes }));
    });

    r.onCommand('mine', async (c) => {
      if (c.userId === null) throw new UserError('User required.');
      const rows = await myRequests(c.env.DB, c.userId);
      if (!rows.length) return c.reply(c.t('mine_empty'));
      return c.reply(`${c.t('mine_title')}\n\n${rows.map((x) => requestCard(x) + (x.status === 'approved' && x.expires_at ? `\n⏳ until ${utc(x.expires_at)} UTC` : '')).join('\n\n')}`);
    });

    r.onCommand('withdraw', async (c, cmd) => {
      if (c.userId === null) throw new UserError('User required.');
      const row = await cancelRequest(c.env.DB, nowSec(), c.userId, parseId(cmd.args));
      return c.reply(fill(c.t('cancelled'), { id: row.id }));
    });

    r.onCommand('panic', (c) => doPanic(c, '/panic command'));

    r.onCommand('pending', guarded(owner, async (c) => {
      const rows = await pendingRequests(c.env.DB, nowSec());
      if (!rows.length) return c.reply(c.t('pending_empty'));
      for (const row of rows) await c.replyWithKeyboard(requestCard(row), voteRows(row.id));
      return null;
    }));

    r.onCommand('addresource', guarded(owner, async (c, cmd) => {
      const { name, maxMinutes, description } = parseResourceArgs(cmd.args);
      const now = nowSec();
      await c.env.DB.prepare(
        'INSERT INTO fe_resources (name, description, max_minutes, created_by, created_at) VALUES (?, ?, ?, ?, ?) ' +
        'ON CONFLICT(name) DO UPDATE SET description = excluded.description, max_minutes = excluded.max_minutes',
      ).bind(name, description, maxMinutes, c.userId, now).run();
      await audit(c.env.DB, now, c.userId!, 'resource_set', { resource: name, detail: `max ${maxMinutes}m` });
      return c.reply(fill(c.t('res_added'), { name: escapeHtml(name), max: maxMinutes }));
    }));

    r.onCommand('delresource', guarded(owner, async (c, cmd) => {
      const name = parseResourceName(cmd.args);
      const now = nowSec();
      const res = await c.env.DB.prepare('DELETE FROM fe_resources WHERE name = ?').bind(name).run();
      if (!res.meta.changes) throw new UserError('No such resource.');
      await audit(c.env.DB, now, c.userId!, 'resource_removed', { resource: name });
      return c.reply(fill(c.t('res_removed'), { name: escapeHtml(name) }));
    }));

    r.onCommand('revoke', guarded(owner, async (c, cmd) => {
      const row = await revokeRequest(c.env.DB, nowSec(), c.userId!, parseId(cmd.args), 'admin /revoke');
      await sendTo(c.api, row.requester_id, `⛔ Your access #${row.id} to <b>${escapeHtml(row.resource)}</b> was revoked by an approver.`);
      return c.reply(fill(c.t('revoked'), { id: row.id }));
    }));

    r.onCommand('audit', guarded(owner, async (c) => {
      const { results } = await c.env.DB.prepare('SELECT * FROM fe_audit ORDER BY id DESC LIMIT 15')
        .all<{ id: number; at: number; actor_id: number; action: string; request_id: number | null; resource: string | null; detail: string | null }>();
      if (!results.length) return c.reply(c.t('audit_empty'));
      return c.replyChunked('<b>Audit (latest 15)</b>\n\n' + results.map((a) =>
        `${utc(a.at)} <code>${a.actor_id}</code> <b>${escapeHtml(a.action)}</b>` +
        `${a.request_id ? ` #${a.request_id}` : ''}${a.resource ? ` ${escapeHtml(a.resource)}` : ''}${a.detail ? ` — ${escapeHtml(a.detail)}` : ''}`,
      ).join('\n'));
    }));

    // Approve / deny: ids come from the button, the voter from Telegram's signed update, never from the text.
    for (const [prefix, decision] of [['fe:ok:', 'approve'], ['fe:no:', 'deny']] as const) {
      r.onCallbackPrefix(prefix, async (c, { rest }) => {
        if (c.userId === null || !isGlobalAdmin(c)) return c.answer(c.t('admins_only'), { show_alert: true });
        try {
          await afterVote(c, await vote(c.env.DB, nowSec(), approvers(c.env), c.userId, parseId(rest), decision));
        } catch (e) {
          if (e instanceof UserError) return c.answer(e.message, { show_alert: true });
          throw e;
        }
        return null;
      });
    }

    r.onCallbackPrefix('fe:panic:', async (c, { rest }) => {
      const r0 = await getRequest(c.env.DB, parseId(rest));
      if (!r0 || r0.requester_id !== c.userId) return c.answer('Not your grant.', { show_alert: true });
      await c.answer();
      return doPanic(c, `"this wasn't me" on grant #${r0.id}`);
    });

    for (const [prefix, answer] of [['fe:me:', 'confirmed'], ['fe:bad:', 'panic']] as const) {
      r.onCallbackPrefix(prefix, async (c, { rest }) => {
        if (c.userId === null) return c.answer();
        try {
          const s = await answerSession(c.env.DB, nowSec(), c.userId, rest, answer);
          await c.answer();
          if (answer === 'confirmed') return c.edit(`✅ ${escapeHtml(s.resource)} · ${escapeHtml(s.source)} — ${c.t('session_ok')}`);
          await c.edit(`🚨 ${escapeHtml(s.resource)} · ${escapeHtml(s.source)} — reported`);
          return doPanic(c, `"this wasn't me" on session ${s.source} @ ${s.resource}`);
        } catch (e) {
          if (e instanceof UserError) return c.answer(e.message, { show_alert: true });
          throw e;
        }
      });
    }
  },
  tasks: {
    notify_approvers: notifyApprovers,
    expire: expireTask,
    alert_approvers: alertApprovers,
  },
  endpoints: { myAccess },
  routes: [
    { method: 'POST', path: '/session', handler: sessionRoute },
    { method: 'POST', path: '/check', handler: (req, env) => checkRoute(req, env) },
  ],
  privacy: {
    tr: 'four-eyes-access taleplerini (kaynak, süre, gerekçe), onaycı oylarını ve oturum uyarılarını 90 gün saklar. Denetim kaydı 90 gün boyunca silinemez; /forget bu kaydı silmez ki çalınmış bir hesap izini silemesin.',
    en: 'four-eyes-access keeps your requests (resource, duration, reason), approver votes and session alerts for 90 days. Audit entries cannot be deleted for 90 days, so /forget does not erase them and a stolen account cannot wipe its trail.',
  },
  forget: (db, userId) => forgetUser(db, userId),
  async cleanup(c) {
    return sweepExpired(c.env.DB, nowSec());
  },
});
